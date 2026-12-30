// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust, bounds-checked ZIP + RFC 1951 Deflate (Inflate) + IEEE CRC-32
//! reader for `.vsix` theme archives.

use crate::ThemeError;

/// Maximum compressed `.vsix` archive size accepted (32 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of entries permitted in a `.vsix` archive.
pub const MAX_ENTRIES: usize = 1024;
/// Maximum uncompressed size of a single archive entry (4 MiB).
pub const MAX_ENTRY_UNCOMPRESSED: usize = 4 * 1024 * 1024;
/// Maximum total uncompressed bytes extracted across one `.vsix` import (16 MiB).
pub const MAX_TOTAL_UNCOMPRESSED: usize = 16 * 1024 * 1024;

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_CD: u32 = 0x0201_4b50;
const SIG_LFH: u32 = 0x0403_4b50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Metadata for one entry parsed from the ZIP Central Directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntryMeta {
    /// Normalized forward-slash relative path inside the archive.
    pub name: String,
    /// Compression method (`0` = Stored, `8` = Deflate).
    pub method: u16,
    /// Expected IEEE 802.3 CRC-32 of the uncompressed payload.
    pub crc32: u32,
    /// Compressed byte length from the Central Directory.
    pub compressed_size: usize,
    /// Uncompressed byte length from the Central Directory.
    pub uncompressed_size: usize,
    /// Byte offset of the Local File Header within the archive.
    pub local_header_offset: usize,
}

/// A parsed, read-only view over a `.vsix` / ZIP archive in memory.
#[derive(Debug)]
pub struct ZipArchive<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryMeta>,
}

impl<'a> ZipArchive<'a> {
    /// Parse a ZIP archive from `data`, enforcing archive size, entry count,
    /// and path-safety limits.
    pub fn parse(data: &'a [u8]) -> Result<Self, ThemeError> {
        if data.len() > MAX_ARCHIVE_BYTES {
            return Err(ThemeError::Zip(format!(
                "archive exceeds {MAX_ARCHIVE_BYTES}-byte limit"
            )));
        }
        if data.len() < 22 {
            return Err(ThemeError::Zip("archive too small for EOCD".into()));
        }

        let eocd_off = find_eocd(data)?;
        let disk_no = read_u16(data, eocd_off + 4)?;
        let cd_disk = read_u16(data, eocd_off + 6)?;
        if disk_no != 0 || cd_disk != 0 {
            return Err(ThemeError::Zip(
                "multi-disk ZIP archives are unsupported".into(),
            ));
        }
        let entry_count = read_u16(data, eocd_off + 10)?;
        let cd_size = read_u32(data, eocd_off + 12)?;
        let cd_offset = read_u32(data, eocd_off + 16)?;
        if entry_count == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
            return Err(ThemeError::Zip("ZIP64 archives are unsupported".into()));
        }
        let entry_count = usize::from(entry_count);
        if entry_count > MAX_ENTRIES {
            return Err(ThemeError::Zip(format!(
                "archive has {entry_count} entries (limit {MAX_ENTRIES})"
            )));
        }

        let cd_start = cd_offset as usize;
        let cd_len = cd_size as usize;
        let cd_end = cd_start
            .checked_add(cd_len)
            .ok_or_else(|| ThemeError::Zip("central directory offset overflow".into()))?;
        if cd_end > eocd_off {
            return Err(ThemeError::Zip(
                "central directory extends past EOCD".into(),
            ));
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut cur = cd_start;
        for _ in 0..entry_count {
            if cur + 46 > cd_end {
                return Err(ThemeError::Zip("truncated central directory entry".into()));
            }
            if read_u32(data, cur)? != SIG_CD {
                return Err(ThemeError::Zip("bad central directory signature".into()));
            }
            let flags = read_u16(data, cur + 8)?;
            if flags & 0x0001 != 0 {
                return Err(ThemeError::Zip(
                    "encrypted ZIP entries are unsupported".into(),
                ));
            }
            let method = read_u16(data, cur + 10)?;
            let crc32 = read_u32(data, cur + 16)?;
            let comp_u32 = read_u32(data, cur + 20)?;
            let uncomp_u32 = read_u32(data, cur + 24)?;
            if comp_u32 == u32::MAX || uncomp_u32 == u32::MAX {
                return Err(ThemeError::Zip("ZIP64 entry sizes are unsupported".into()));
            }
            let name_len = usize::from(read_u16(data, cur + 28)?);
            let extra_len = usize::from(read_u16(data, cur + 30)?);
            let comment_len = usize::from(read_u16(data, cur + 32)?);
            let lfh_off_u32 = read_u32(data, cur + 42)?;
            if lfh_off_u32 == u32::MAX {
                return Err(ThemeError::Zip("ZIP64 header offset is unsupported".into()));
            }

            let name_start = cur + 46;
            let name_end = name_start + name_len;
            let next_cur = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| ThemeError::Zip("central directory entry overflow".into()))?;
            if next_cur > cd_end {
                return Err(ThemeError::Zip(
                    "central directory entry exceeds directory bounds".into(),
                ));
            }

            let raw_name = std::str::from_utf8(&data[name_start..name_end])
                .map_err(|_| ThemeError::Zip("non-UTF-8 entry path".into()))?;
            let name = sanitize_zip_path(raw_name)?;

            entries.push(ZipEntryMeta {
                name,
                method,
                crc32,
                compressed_size: comp_u32 as usize,
                uncompressed_size: uncomp_u32 as usize,
                local_header_offset: lfh_off_u32 as usize,
            });
            cur = next_cur;
        }

        Ok(Self { data, entries })
    }

    /// Return all parsed entry metadata records.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    /// Extract and verify a single entry by exact normalized path, capping the
    /// uncompressed output at `max_bytes`.
    pub fn read_entry(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
        let meta = self
            .entries
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| ThemeError::Zip(format!("missing archive entry: {name}")))?;
        self.extract_meta(meta, max_bytes)
    }

    /// Extract and verify a single entry matching `name` case-insensitively.
    pub fn read_entry_case_insensitive(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ThemeError> {
        if let Some(meta) = self.entries.iter().find(|e| e.name == name) {
            return self.extract_meta(meta, max_bytes);
        }
        let meta = self
            .entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| ThemeError::Zip(format!("missing archive entry: {name}")))?;
        self.extract_meta(meta, max_bytes)
    }

    fn extract_meta(&self, meta: &ZipEntryMeta, max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
        let limit = max_bytes.min(MAX_ENTRY_UNCOMPRESSED);
        if meta.uncompressed_size > limit {
            return Err(ThemeError::Zip(format!(
                "entry '{}' uncompressed size {} exceeds limit {}",
                meta.name, meta.uncompressed_size, limit
            )));
        }

        let off = meta.local_header_offset;
        if off + 30 > self.data.len() {
            return Err(ThemeError::Zip("truncated local file header".into()));
        }
        if read_u32(self.data, off)? != SIG_LFH {
            return Err(ThemeError::Zip("bad local file header signature".into()));
        }
        let lfh_name_len = usize::from(read_u16(self.data, off + 26)?);
        let lfh_extra_len = usize::from(read_u16(self.data, off + 28)?);
        let payload_start = off
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| ThemeError::Zip("local file header offset overflow".into()))?;
        let payload_end = payload_start
            .checked_add(meta.compressed_size)
            .ok_or_else(|| ThemeError::Zip("compressed payload overflow".into()))?;
        if payload_end > self.data.len() {
            return Err(ThemeError::Zip(
                "compressed payload extends past end of archive".into(),
            ));
        }

        let compressed = &self.data[payload_start..payload_end];
        let out = match meta.method {
            METHOD_STORED => {
                if compressed.len() != meta.uncompressed_size {
                    return Err(ThemeError::Zip(
                        "stored entry size mismatch between header and payload".into(),
                    ));
                }
                compressed.to_vec()
            }
            METHOD_DEFLATE => inflate_raw(compressed, limit)?,
            other => {
                return Err(ThemeError::Zip(format!(
                    "unsupported ZIP compression method {other} for '{}'",
                    meta.name
                )));
            }
        };

        if out.len() != meta.uncompressed_size {
            return Err(ThemeError::Zip(format!(
                "entry '{}' decompressed to {} bytes, expected {}",
                meta.name,
                out.len(),
                meta.uncompressed_size
            )));
        }
        let actual_crc = crc32(&out);
        if actual_crc != meta.crc32 {
            return Err(ThemeError::Zip(format!(
                "CRC-32 mismatch for '{}': got {actual_crc:#010x}, expected {:#010x}",
                meta.name, meta.crc32
            )));
        }
        Ok(out)
    }
}

fn find_eocd(data: &[u8]) -> Result<usize, ThemeError> {
    let min_start = data.len().saturating_sub(22 + 65_535);
    let max_start = data.len() - 22;
    for off in (min_start..=max_start).rev() {
        if read_u32(data, off)? == SIG_EOCD {
            let comment_len = usize::from(read_u16(data, off + 20)?);
            if off + 22 + comment_len == data.len() {
                return Ok(off);
            }
        }
    }
    Err(ThemeError::Zip("end of central directory not found".into()))
}

fn sanitize_zip_path(raw: &str) -> Result<String, ThemeError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(ThemeError::Zip("empty or NUL-containing entry path".into()));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(ThemeError::Zip(format!("absolute path in archive: {raw}")));
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ThemeError::Zip(format!(
            "drive-prefixed path in archive: {raw}"
        )));
    }
    let mut parts = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(ThemeError::Zip(format!(
                "path traversal component in archive: {raw}"
            )));
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, ThemeError> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| ThemeError::Zip("unexpected end of archive".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, ThemeError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| ThemeError::Zip("unexpected end of archive".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Compute the IEEE 802.3 CRC-32 checksum of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1951 Inflate (raw deflate stream)
// ---------------------------------------------------------------------------

const MAX_CODE_BITS: usize = 15;

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure(&mut self, bits: u8) -> Result<(), ThemeError> {
        while self.bit_count < bits {
            if self.pos >= self.data.len() {
                return Err(ThemeError::Zip("unexpected end of deflate stream".into()));
            }
            self.bit_buf |= u64::from(self.data[self.pos]) << self.bit_count;
            self.pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ThemeError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
        let rewind = usize::from(self.bit_count / 8);
        self.pos -= rewind;
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, ThemeError> {
        let slice = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| ThemeError::Zip("truncated stored deflate block".into()))?;
        self.pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_aligned_slice(&mut self, len: usize) -> Result<&'a [u8], ThemeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ThemeError::Zip("stored block length overflow".into()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| ThemeError::Zip("truncated stored deflate payload".into()))?;
        self.pos = end;
        Ok(slice)
    }
}

struct HuffmanTable {
    counts: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ThemeError> {
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        let mut max_len = 0usize;
        let mut total_syms = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_CODE_BITS {
                return Err(ThemeError::Zip("Huffman code length exceeds 15".into()));
            }
            if l > 0 {
                counts[l] += 1;
                total_syms += 1;
                if l > max_len {
                    max_len = l;
                }
            }
        }

        if total_syms == 0 {
            return Ok(Self {
                counts,
                symbols: Vec::new(),
                max_len: 0,
            });
        }

        // Verify the code is not oversubscribed.
        let mut left = 1i32;
        for &count in &counts[1..=MAX_CODE_BITS] {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err(ThemeError::Zip("oversubscribed Huffman tree".into()));
            }
        }

        let mut offsets = [0usize; MAX_CODE_BITS + 1];
        let mut acc = 0usize;
        for len in 1..=MAX_CODE_BITS {
            offsets[len] = acc;
            acc += usize::from(counts[len]);
        }

        let mut symbols = vec![0u16; total_syms];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ThemeError> {
        if self.max_len == 0 {
            return Err(ThemeError::Zip(
                "attempted to decode from empty Huffman table".into(),
            ));
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=self.max_len {
            let bit = reader.read_bits(1)? as i32;
            code |= bit;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ThemeError::Zip(
            "invalid Huffman code in deflate stream".into(),
        ))
    }
}

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), ThemeError> {
    let mut lit_lengths = [0u8; 288];
    for len in &mut lit_lengths[0..144] {
        *len = 8;
    }
    for len in &mut lit_lengths[144..256] {
        *len = 9;
    }
    for len in &mut lit_lengths[256..280] {
        *len = 7;
    }
    for len in &mut lit_lengths[280..288] {
        *len = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit_lengths)?,
        HuffmanTable::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), ThemeError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(ThemeError::Zip(
            "invalid dynamic Huffman header counts".into(),
        ));
    }

    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[CL_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or_else(|| {
                    ThemeError::Zip("repeat code 16 with no previous length".into())
                })?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(ThemeError::Zip("code length repeat overflows table".into()));
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(ThemeError::Zip("zero repeat 17 overflows table".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(ThemeError::Zip("zero repeat 18 overflows table".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(ThemeError::Zip("invalid code-length symbol".into())),
        }
    }

    if lengths[256] == 0 {
        return Err(ThemeError::Zip(
            "dynamic Huffman table missing end-of-block symbol 256".into(),
        ));
    }

    let lit_table = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist_table = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit_table, dist_table))
}

/// Decompress a raw RFC 1951 Deflate stream, failing immediately if the output
/// would exceed `max_bytes`.
pub fn inflate_raw(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(ThemeError::Zip(
                        "stored deflate block LEN/NLEN mismatch".into(),
                    ));
                }
                let len = usize::from(len);
                if out.len().saturating_add(len) > max_bytes {
                    return Err(ThemeError::Zip(format!(
                        "decompressed output exceeds {max_bytes}-byte limit"
                    )));
                }
                out.extend_from_slice(reader.read_aligned_slice(len)?);
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    fixed_tables()?
                } else {
                    read_dynamic_tables(&mut reader)?
                };
                loop {
                    let sym = lit_table.decode(&mut reader)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_bytes {
                                return Err(ThemeError::Zip(format!(
                                    "decompressed output exceeds {max_bytes}-byte limit"
                                )));
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let len_idx = usize::from(sym - 257);
                            let extra_len = reader.read_bits(LENGTH_EXTRA[len_idx])? as usize;
                            let length = LENGTH_BASE[len_idx] + extra_len;

                            let dist_sym = usize::from(dist_table.decode(&mut reader)?);
                            if dist_sym >= 30 {
                                return Err(ThemeError::Zip(
                                    "invalid deflate distance code".into(),
                                ));
                            }
                            let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                            let distance = DIST_BASE[dist_sym] + extra_dist;

                            if distance == 0 || distance > out.len() {
                                return Err(ThemeError::Zip(
                                    "deflate back-reference beyond output start".into(),
                                ));
                            }
                            if out.len().saturating_add(length) > max_bytes {
                                return Err(ThemeError::Zip(format!(
                                    "decompressed output exceeds {max_bytes}-byte limit"
                                )));
                            }
                            // Byte-by-byte copy handles overlapping RLE (distance < length).
                            for _ in 0..length {
                                let b = out[out.len() - distance];
                                out.push(b);
                            }
                        }
                        _ => return Err(ThemeError::Zip("invalid literal/length symbol".into())),
                    }
                }
            }
            _ => return Err(ThemeError::Zip("reserved deflate block type 3".into())),
        }

        if bfinal == 1 {
            break;
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn inflate_stored_block_and_cap() {
        // BFINAL=1, BTYPE=00, LEN=5, NLEN=!5, "hello"
        let stream = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate_raw(&stream, 16).unwrap(), b"hello");
        assert!(inflate_raw(&stream, 4).is_err());
    }

    #[test]
    fn sanitize_rejects_traversal_and_absolute_paths() {
        assert!(sanitize_zip_path("../evil.json").is_err());
        assert!(sanitize_zip_path("extension/../../evil.json").is_err());
        assert!(sanitize_zip_path("/etc/passwd").is_err());
        assert!(sanitize_zip_path("C:\\Windows\\win.ini").is_err());
        assert_eq!(
            sanitize_zip_path("extension\\themes\\dark.json").unwrap(),
            "extension/themes/dark.json"
        );
    }
}
