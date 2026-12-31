// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Plain-text, git-friendly sorted JSONL persistence for human analysis edits
//! (renames, comments, and sticky function rejections).
//!
//! Each record carries a stable [`Anchor`] (`binary` SHA-256, `va`, and short
//! `byte_hash`). Files are sorted by virtual address ascending and written
//! atomically (temp file + rename) so a crash never corrupts human work and two
//! analysts annotating different functions produce clean, non-overlapping diffs.

use fg_core::Va;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Hard cap on a single JSONL line to defend against hostile project files.
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Stable anchor tying a human edit to a binary location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// Lowercase SHA-256 hex digest of the binary bytes.
    pub binary: String,
    /// Virtual address of the annotated entity.
    pub va: Va,
    /// Lowercase hex of up to the first 8 bytes at `va` (empty if unmapped).
    pub byte_hash: String,
}

/// What kind of human decision a [`UserRecord`] stores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UserRecordKind {
    /// Human-assigned name for a function or symbol at `anchor.va`.
    Rename {
        /// The new name.
        name: String,
    },
    /// Human comment attached to `anchor.va`.
    Comment {
        /// Comment text.
        text: String,
    },
    /// Sticky rejection of `IsFunction(anchor.va)`.
    RejectFunction,
}

/// One line in a user-layer JSONL file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// Where the decision applies.
    pub anchor: Anchor,
    /// The decision itself.
    #[serde(flatten)]
    pub kind: UserRecordKind,
    /// Unix timestamp (seconds) when the record was last modified.
    pub updated_epoch_s: u64,
}

/// In-memory collection of all human edits for one binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserLayer {
    /// User-assigned names, sorted by VA.
    pub names: BTreeMap<Va, UserRecord>,
    /// User comments, sorted by VA.
    pub comments: BTreeMap<Va, UserRecord>,
    /// Sticky function rejections, sorted by VA.
    pub rejected_functions: BTreeMap<Va, UserRecord>,
}

/// Why reading or writing the user layer failed.
#[derive(Debug)]
pub enum UserLayerError {
    /// Filesystem I/O error.
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// A JSONL line was malformed or failed validation.
    Corrupt {
        /// File involved.
        file: PathBuf,
        /// 1-based line number.
        line: usize,
        /// Description of the failure.
        message: String,
    },
    /// A record targeted a different binary SHA-256 than the open session.
    BinaryMismatch {
        /// Expected binary SHA-256 hex.
        expected: String,
        /// SHA-256 hex found in the file.
        found: String,
    },
}

impl fmt::Display for UserLayerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserLayerError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            UserLayerError::Corrupt {
                file,
                line,
                message,
            } => write!(
                f,
                "{}:{line}: corrupt user record: {message}",
                file.display()
            ),
            UserLayerError::BinaryMismatch { expected, found } => {
                write!(f, "user layer targets binary {found}, expected {expected}")
            }
        }
    }
}

impl std::error::Error for UserLayerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UserLayerError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl UserLayer {
    /// True if no human edits are stored.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.comments.is_empty() && self.rejected_functions.is_empty()
    }

    /// Writes `names.jsonl`, `comments.jsonl`, and `rejections.jsonl` under
    /// `user_dir`, sorted by VA ascending and replaced atomically.
    pub fn save_dir(&self, user_dir: &Path) -> Result<(), UserLayerError> {
        fs::create_dir_all(user_dir).map_err(|source| UserLayerError::Io {
            path: user_dir.to_path_buf(),
            source,
        })?;
        write_jsonl_atomic(&user_dir.join("names.jsonl"), self.names.values())?;
        write_jsonl_atomic(&user_dir.join("comments.jsonl"), self.comments.values())?;
        write_jsonl_atomic(
            &user_dir.join("rejections.jsonl"),
            self.rejected_functions.values(),
        )?;
        Ok(())
    }

    /// Loads `names.jsonl`, `comments.jsonl`, and `rejections.jsonl` from
    /// `user_dir`. A missing directory or missing individual file is treated as
    /// empty.
    pub fn load_dir(
        user_dir: &Path,
        expected_binary_sha256: &str,
    ) -> Result<UserLayer, UserLayerError> {
        let mut layer = UserLayer::default();
        if !user_dir.exists() {
            return Ok(layer);
        }
        for rec in read_jsonl(&user_dir.join("names.jsonl"), expected_binary_sha256)? {
            match &rec.kind {
                UserRecordKind::Rename { name } => {
                    if name.trim().is_empty() || name.chars().any(char::is_control) {
                        return Err(UserLayerError::Corrupt {
                            file: user_dir.join("names.jsonl"),
                            line: 1,
                            message: format!("invalid rename target {name:?}"),
                        });
                    }
                    layer.names.insert(rec.anchor.va, rec);
                }
                _ => {
                    return Err(UserLayerError::Corrupt {
                        file: user_dir.join("names.jsonl"),
                        line: 1,
                        message: "unexpected non-rename record in names.jsonl".into(),
                    });
                }
            }
        }
        for rec in read_jsonl(&user_dir.join("comments.jsonl"), expected_binary_sha256)? {
            match &rec.kind {
                UserRecordKind::Comment { .. } => {
                    layer.comments.insert(rec.anchor.va, rec);
                }
                _ => {
                    return Err(UserLayerError::Corrupt {
                        file: user_dir.join("comments.jsonl"),
                        line: 1,
                        message: "unexpected non-comment record in comments.jsonl".into(),
                    });
                }
            }
        }
        for rec in read_jsonl(&user_dir.join("rejections.jsonl"), expected_binary_sha256)? {
            match &rec.kind {
                UserRecordKind::RejectFunction => {
                    layer.rejected_functions.insert(rec.anchor.va, rec);
                }
                _ => {
                    return Err(UserLayerError::Corrupt {
                        file: user_dir.join("rejections.jsonl"),
                        line: 1,
                        message: "unexpected non-rejection record in rejections.jsonl".into(),
                    });
                }
            }
        }
        Ok(layer)
    }
}

/// Formats up to the first 8 bytes at an anchor as lowercase hexadecimal.
pub fn short_byte_hash(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = bytes.len().min(8);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Default per-binary project directory under XDG data home:
/// `$XDG_DATA_HOME/fulgurite/projects/<sha256>`,
/// `%LOCALAPPDATA%\fulgurite\projects\<sha256>` on Windows, or
/// `$HOME/.local/share/fulgurite/projects/<sha256>` on Unix.
pub fn default_project_dir(binary_sha256: &str) -> PathBuf {
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
    }
    .unwrap_or_else(std::env::temp_dir);
    base.join("fulgurite").join("projects").join(binary_sha256)
}

fn write_jsonl_atomic<'a>(
    path: &Path,
    records: impl Iterator<Item = &'a UserRecord>,
) -> Result<(), UserLayerError> {
    let tmp = path.with_extension("jsonl.tmp");
    let mut file = fs::File::create(&tmp).map_err(|source| UserLayerError::Io {
        path: tmp.clone(),
        source,
    })?;
    for rec in records {
        let line = serde_json::to_string(rec).map_err(|e| UserLayerError::Corrupt {
            file: path.to_path_buf(),
            line: 0,
            message: format!("encode failed: {e}"),
        })?;
        writeln!(file, "{line}").map_err(|source| UserLayerError::Io {
            path: tmp.clone(),
            source,
        })?;
    }
    file.sync_all().map_err(|source| UserLayerError::Io {
        path: tmp.clone(),
        source,
    })?;
    drop(file);
    fs::rename(&tmp, path).map_err(|source| UserLayerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn read_jsonl(
    path: &Path,
    expected_binary_sha256: &str,
) -> Result<Vec<UserRecord>, UserLayerError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path).map_err(|source| UserLayerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut line_no = 0usize;
    loop {
        buf.clear();
        let read = reader
            .read_line(&mut buf)
            .map_err(|source| UserLayerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if read == 0 {
            break;
        }
        line_no += 1;
        if buf.len() > MAX_LINE_BYTES {
            return Err(UserLayerError::Corrupt {
                file: path.to_path_buf(),
                line: line_no,
                message: format!("line exceeds {MAX_LINE_BYTES}-byte limit"),
            });
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: UserRecord =
            serde_json::from_str(trimmed).map_err(|e| UserLayerError::Corrupt {
                file: path.to_path_buf(),
                line: line_no,
                message: e.to_string(),
            })?;
        if rec.anchor.binary != expected_binary_sha256 {
            return Err(UserLayerError::BinaryMismatch {
                expected: expected_binary_sha256.to_string(),
                found: rec.anchor.binary,
            });
        }
        out.push(rec);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fg-store-user-layer-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn roundtrip_sorted_jsonl_and_mismatch_guard() {
        let sha = "a".repeat(64);
        let mut layer = UserLayer::default();
        layer.names.insert(
            Va(0x402000),
            UserRecord {
                anchor: Anchor {
                    binary: sha.clone(),
                    va: Va(0x402000),
                    byte_hash: short_byte_hash(&[0x55, 0x48, 0x89, 0xe5]),
                },
                kind: UserRecordKind::Rename {
                    name: "parse_header".into(),
                },
                updated_epoch_s: 1_700_000_000,
            },
        );
        layer.names.insert(
            Va(0x401000),
            UserRecord {
                anchor: Anchor {
                    binary: sha.clone(),
                    va: Va(0x401000),
                    byte_hash: short_byte_hash(&[0xf3, 0x0f, 0x1e, 0xfa]),
                },
                kind: UserRecordKind::Rename {
                    name: "entry_helper".into(),
                },
                updated_epoch_s: 1_700_000_001,
            },
        );
        layer.comments.insert(
            Va(0x402010),
            UserRecord {
                anchor: Anchor {
                    binary: sha.clone(),
                    va: Va(0x402010),
                    byte_hash: short_byte_hash(&[0x90]),
                },
                kind: UserRecordKind::Comment {
                    text: "checks magic".into(),
                },
                updated_epoch_s: 1_700_000_002,
            },
        );
        layer.rejected_functions.insert(
            Va(0x404000),
            UserRecord {
                anchor: Anchor {
                    binary: sha.clone(),
                    va: Va(0x404000),
                    byte_hash: short_byte_hash(&[0x00, 0x00]),
                },
                kind: UserRecordKind::RejectFunction,
                updated_epoch_s: 1_700_000_003,
            },
        );

        let dir = temp_dir("roundtrip");
        layer.save_dir(&dir).expect("save");

        // Verify deterministic VA-sorted lines in names.jsonl
        let raw = fs::read_to_string(dir.join("names.jsonl")).expect("read names");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("entry_helper"));
        assert!(lines[1].contains("parse_header"));

        let loaded = UserLayer::load_dir(&dir, &sha).expect("load");
        assert_eq!(loaded, layer);

        // Wrong binary hash is refused.
        let wrong = "b".repeat(64);
        assert!(matches!(
            UserLayer::load_dir(&dir, &wrong),
            Err(UserLayerError::BinaryMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_loads_empty_and_corrupt_line_fails() {
        let dir = temp_dir("corrupt");
        let sha = "c".repeat(64);
        assert!(UserLayer::load_dir(&dir, &sha).expect("missing").is_empty());

        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("names.jsonl"), "{not valid json\n").expect("write");
        assert!(matches!(
            UserLayer::load_dir(&dir, &sha),
            Err(UserLayerError::Corrupt { line: 1, .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
