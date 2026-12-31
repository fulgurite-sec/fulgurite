// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Local theme library and atomic XDG JSON persistence.

use crate::builtin::{builtin_themes, default_theme};
use crate::{Theme, ThemeError, ThemeSource};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Hard cap on a single saved user theme JSON file on disk (256 KiB).
pub const MAX_SAVED_THEME_BYTES: usize = 256 * 1024;
const MAX_ID_LEN: usize = 96;

/// Default user themes directory (`$XDG_DATA_HOME/fulgurite/themes`,
/// `%LOCALAPPDATA%\fulgurite\themes` on Windows, or
/// `$HOME/.local/share/fulgurite/themes` on Unix).
#[must_use]
pub fn default_themes_dir() -> PathBuf {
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
    base.join("fulgurite").join("themes")
}

/// Convert an arbitrary display/extension label into a safe, lowercase slug ID
/// (`[a-z0-9-]`, max 96 bytes).
pub fn sanitize_theme_id(raw: &str) -> Result<String, ThemeError> {
    let mut out = String::with_capacity(raw.len().min(MAX_ID_LEN));
    let mut prev_dash = false;
    for ch in raw.chars() {
        if out.len() >= MAX_ID_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return Err(ThemeError::InvalidId(raw.to_string()));
    }
    Ok(out)
}

/// Verify that `id` is already a strict, filename-safe theme identifier
/// (`[a-z0-9_-]`, non-empty, `<= 96` bytes).
pub fn validate_theme_id(id: &str) -> Result<(), ThemeError> {
    if id.is_empty()
        || id.len() > MAX_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ThemeError::InvalidId(id.to_string()));
    }
    Ok(())
}

/// Persist `theme` atomically as `<dir>/<id>.json` via temp file + `sync_all` + rename.
pub fn save_theme(dir: &Path, theme: &Theme) -> Result<PathBuf, ThemeError> {
    validate_theme_id(&theme.id)?;
    fs::create_dir_all(dir).map_err(|source| ThemeError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let target = dir.join(format!("{}.json", theme.id));
    let tmp = dir.join(format!("{}.json.tmp", theme.id));
    let payload = serde_json::to_vec_pretty(theme)
        .map_err(|e| ThemeError::InvalidTheme(format!("encode theme failed: {e}")))?;
    if payload.len() > MAX_SAVED_THEME_BYTES {
        return Err(ThemeError::InvalidTheme(format!(
            "serialized theme exceeds {MAX_SAVED_THEME_BYTES}-byte limit"
        )));
    }

    let mut file = fs::File::create(&tmp).map_err(|source| ThemeError::Io {
        path: tmp.clone(),
        source,
    })?;
    file.write_all(&payload).map_err(|source| ThemeError::Io {
        path: tmp.clone(),
        source,
    })?;
    file.sync_all().map_err(|source| ThemeError::Io {
        path: tmp.clone(),
        source,
    })?;
    drop(file);

    fs::rename(&tmp, &target).map_err(|source| ThemeError::Io {
        path: target.clone(),
        source,
    })?;
    Ok(target)
}

/// Remove a user-installed theme `<dir>/<id>.json` if it exists.
///
/// Returns `Ok(true)` if the file was deleted, `Ok(false)` if it did not exist.
pub fn remove_user_theme(dir: &Path, id: &str) -> Result<bool, ThemeError> {
    validate_theme_id(id)?;
    let target = dir.join(format!("{id}.json"));
    if !target.exists() {
        return Ok(false);
    }
    fs::remove_file(&target).map_err(|source| ThemeError::Io {
        path: target,
        source,
    })?;
    Ok(true)
}

/// Combined registry of the 24 built-in themes and user-installed themes.
#[derive(Clone, Debug)]
pub struct ThemeRegistry {
    builtins: Vec<Theme>,
    user: BTreeMap<String, Theme>,
}

impl Default for ThemeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ThemeRegistry {
    /// Create a registry containing only the 24 built-in themes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            builtins: builtin_themes(),
            user: BTreeMap::new(),
        }
    }

    /// Load the 24 built-in themes plus every valid `.json` user theme in `dir`.
    ///
    /// Non-existent directories return an empty user set without error. Malformed
    /// or oversized files in `dir` are skipped so a single corrupt file never
    /// prevents the GUI from launching.
    pub fn load_dir(dir: &Path) -> Result<Self, ThemeError> {
        let mut reg = Self::new();
        if !dir.exists() {
            return Ok(reg);
        }
        let entries = fs::read_dir(dir).map_err(|source| ThemeError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() || meta.len() > MAX_SAVED_THEME_BYTES as u64 {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else { continue };
            let Ok(theme) = serde_json::from_slice::<Theme>(&bytes) else {
                continue;
            };
            if validate_theme_id(&theme.id).is_err() {
                continue;
            }
            if matches!(theme.source, ThemeSource::Builtin) {
                continue;
            }
            reg.user.insert(theme.id.clone(), theme);
        }
        Ok(reg)
    }

    /// Return all themes: the 24 built-ins in curated order, followed by
    /// user-installed themes sorted by ID.
    #[must_use]
    pub fn list(&self) -> Vec<&Theme> {
        let mut out = Vec::with_capacity(self.builtins.len() + self.user.len());
        out.extend(self.builtins.iter());
        out.extend(self.user.values());
        out
    }

    /// Look up a theme by `id` (checks built-ins first, then user themes).
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Theme> {
        self.builtins
            .iter()
            .find(|t| t.id == id)
            .or_else(|| self.user.get(id))
    }

    /// Return the default theme (`Fulgurite Obsidian`).
    #[must_use]
    pub fn default_theme(&self) -> Theme {
        self.builtins.first().cloned().unwrap_or_else(default_theme)
    }

    /// Register or replace a user theme in memory.
    pub fn install_theme(&mut self, theme: Theme) -> Result<(), ThemeError> {
        validate_theme_id(&theme.id)?;
        self.user.insert(theme.id.clone(), theme);
        Ok(())
    }

    /// Remove a user theme from memory by `id` (built-ins cannot be removed).
    pub fn remove_user_theme(&mut self, id: &str) -> bool {
        self.user.remove(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_validate_ids() {
        assert_eq!(
            sanitize_theme_id("Catppuccin: Mocha (Dark)!").unwrap(),
            "catppuccin-mocha-dark"
        );
        assert!(validate_theme_id("../escape").is_err());
        assert!(validate_theme_id("a/b").is_err());
        assert!(validate_theme_id("valid-id_1").is_ok());
    }
}
