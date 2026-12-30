// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust virtualized directory browser (`FileBrowserModel`) powering
//! Fulgurite's themed, editable-path file picker (`FileBrowserDialog.qml`).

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
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(QString, current_dir)]
        #[qproperty(QString, selected_path)]
        #[qproperty(QString, filter_mode)]
        #[qproperty(bool, show_hidden)]
        #[qproperty(i32, total_count)]
        #[qproperty(i32, filtered_count)]
        #[qproperty(QString, error_text)]
        #[qproperty(QString, places_json)]
        type FileBrowserModel = super::FileBrowserModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut FileBrowserModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut FileBrowserModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &FileBrowserModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &FileBrowserModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &FileBrowserModel) -> QHash_i32_QByteArray;

        /// Navigates into `path` (expands `~` and `file://`; empty falls back to last dir / `$HOME`).
        #[qinvokable]
        fn open_directory(self: Pin<&mut FileBrowserModel>, path: QString);

        /// Navigates to the parent of `current_dir`.
        #[qinvokable]
        fn go_up(self: Pin<&mut FileBrowserModel>);

        /// Live case-insensitive filename substring filter (index-filtered, zero disk I/O).
        #[qinvokable]
        fn apply_name_filter(self: Pin<&mut FileBrowserModel>, query: QString);

        /// Switches between `"binary"` (all files) and `"theme"` (`.vsix`/`.json`/`.jsonc`).
        #[qinvokable]
        fn apply_mode(self: Pin<&mut FileBrowserModel>, mode: QString);

        /// Toggles visibility of `.dotfiles`.
        #[qinvokable]
        fn toggle_hidden(self: Pin<&mut FileBrowserModel>);

        /// Marks `full_path` as the selected entry in the list.
        #[qinvokable]
        fn select_entry(self: Pin<&mut FileBrowserModel>, full_path: QString);

        /// Resolves a pasted/typed path in the editable path bar.
        /// Navigates into it and returns `""` if it is a directory; returns the
        /// resolved file path if it is an existing file; sets `error_text` and
        /// returns `""` if not found.
        #[qinvokable]
        fn resolve_input(self: Pin<&mut FileBrowserModel>, raw: QString) -> QString;
    }
}

use crate::hub::format_bytes;
use crate::theme_bridge::strip_file_url;
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

#[derive(Clone, Debug)]
struct FileEntry {
    name: String,
    full_path: String,
    is_dir: bool,
    is_symlink: bool,
    is_hidden: bool,
    size_text: String,
    kind_badge: String,
}

pub struct FileBrowserModelRust {
    current_dir: QString,
    selected_path: QString,
    filter_mode: QString,
    show_hidden: bool,
    total_count: i32,
    filtered_count: i32,
    error_text: QString,
    places_json: QString,

    all: Vec<FileEntry>,
    visible: Vec<usize>,
    name_query: String,
    mode_str: String,
    selected_str: String,
    current_dir_path: PathBuf,
}

impl Default for FileBrowserModelRust {
    fn default() -> Self {
        let places = build_places_json();
        let home = default_start_dir();
        Self {
            current_dir: QString::from(home.to_string_lossy().as_ref()),
            selected_path: QString::from(""),
            filter_mode: QString::from("binary"),
            show_hidden: false,
            total_count: 0,
            filtered_count: 0,
            error_text: QString::from(""),
            places_json: QString::from(places.as_str()),

            all: Vec::new(),
            visible: Vec::new(),
            name_query: String::new(),
            mode_str: "binary".to_string(),
            selected_str: String::new(),
            current_dir_path: home,
        }
    }
}

impl FileBrowserModelRust {
    fn rebuild_indices(&mut self) {
        self.visible = filter_entry_indices(
            &self.all,
            &self.name_query,
            &self.mode_str,
            self.show_hidden,
        );
    }
}

impl qobject::FileBrowserModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().visible.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("name"));
        roles.insert(USER_ROLE + 1, QByteArray::from("fullPath"));
        roles.insert(USER_ROLE + 2, QByteArray::from("isDir"));
        roles.insert(USER_ROLE + 3, QByteArray::from("isSymlink"));
        roles.insert(USER_ROLE + 4, QByteArray::from("sizeText"));
        roles.insert(USER_ROLE + 5, QByteArray::from("kindBadge"));
        roles.insert(USER_ROLE + 6, QByteArray::from("isSelected"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let r = self.rust();
        let Some(&idx) = r.visible.get(row) else {
            return QVariant::default();
        };
        let item = &r.all[idx];
        match role {
            x if x == USER_ROLE => qvar_str(&item.name),
            x if x == USER_ROLE + 1 => qvar_str(&item.full_path),
            x if x == USER_ROLE + 2 => qvar_bool(item.is_dir),
            x if x == USER_ROLE + 3 => qvar_bool(item.is_symlink),
            x if x == USER_ROLE + 4 => qvar_str(&item.size_text),
            x if x == USER_ROLE + 5 => qvar_str(&item.kind_badge),
            x if x == USER_ROLE + 6 => {
                qvar_bool(!r.selected_str.is_empty() && item.full_path == r.selected_str)
            }
            _ => QVariant::default(),
        }
    }

    pub fn open_directory(mut self: Pin<&mut Self>, path: QString) {
        let raw = path.to_string();
        let target = if raw.trim().is_empty() {
            default_start_dir()
        } else {
            let expanded = expand_user_path(&raw, &self.rust().current_dir_path);
            if expanded.is_file() {
                expanded
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(default_start_dir)
            } else {
                expanded
            }
        };

        let resolved = if target.exists() {
            fs::canonicalize(&target).unwrap_or(target)
        } else {
            target
        };

        match read_directory_entries(&resolved) {
            Ok(entries) => {
                let dir_str = resolved.to_string_lossy().into_owned();
                self.as_mut().begin_reset_model();
                {
                    let mut r = self.as_mut().rust_mut();
                    r.current_dir_path = resolved;
                    r.all = entries;
                    r.selected_str.clear();
                    r.rebuild_indices();
                }
                self.as_mut().end_reset_model();
                let total = self.rust().all.len() as i32;
                let filtered = self.rust().visible.len() as i32;
                self.as_mut()
                    .set_current_dir(QString::from(dir_str.as_str()));
                self.as_mut().set_selected_path(QString::from(""));
                self.as_mut().set_error_text(QString::from(""));
                self.as_mut().set_total_count(total);
                self.as_mut().set_filtered_count(filtered);
            }
            Err(err) => {
                self.as_mut().set_error_text(QString::from(
                    format!("Cannot open folder {}: {err}", resolved.display()).as_str(),
                ));
            }
        }
    }

    pub fn go_up(mut self: Pin<&mut Self>) {
        let parent = self.rust().current_dir_path.parent().map(Path::to_path_buf);
        if let Some(p) = parent {
            self.as_mut()
                .open_directory(QString::from(p.to_string_lossy().as_ref()));
        }
    }

    pub fn apply_name_filter(mut self: Pin<&mut Self>, query: QString) {
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.name_query = query.to_string();
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let filtered = self.rust().visible.len() as i32;
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn apply_mode(mut self: Pin<&mut Self>, mode: QString) {
        let m = if mode.to_string() == "theme" {
            "theme"
        } else {
            "binary"
        };
        self.as_mut().set_filter_mode(QString::from(m));
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.mode_str = m.to_string();
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let filtered = self.rust().visible.len() as i32;
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn toggle_hidden(mut self: Pin<&mut Self>) {
        let next = !*self.show_hidden();
        self.as_mut().set_show_hidden(next);
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rebuild_indices();
        self.as_mut().end_reset_model();
        let filtered = self.rust().visible.len() as i32;
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn select_entry(mut self: Pin<&mut Self>, full_path: QString) {
        let s = full_path.to_string();
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().selected_str = s.clone();
        self.as_mut().end_reset_model();
        self.as_mut().set_selected_path(QString::from(s.as_str()));
        self.as_mut().set_error_text(QString::from(""));
    }

    pub fn resolve_input(mut self: Pin<&mut Self>, raw: QString) -> QString {
        let input = raw.to_string();
        if input.trim().is_empty() {
            return QString::from("");
        }
        let resolved = expand_user_path(&input, &self.rust().current_dir_path);
        match classify_resolved_path(&resolved) {
            ResolvedTarget::Directory(dir) => {
                self.as_mut()
                    .open_directory(QString::from(dir.to_string_lossy().as_ref()));
                QString::from("")
            }
            ResolvedTarget::File(file) => {
                self.as_mut().set_error_text(QString::from(""));
                QString::from(file.to_string_lossy().as_ref())
            }
            ResolvedTarget::NotFound(p) => {
                self.as_mut().set_error_text(QString::from(
                    format!("Path not found: {}", p.display()).as_str(),
                ));
                QString::from("")
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ResolvedTarget {
    Directory(PathBuf),
    File(PathBuf),
    NotFound(PathBuf),
}

fn classify_resolved_path(path: &Path) -> ResolvedTarget {
    if !path.exists() {
        return ResolvedTarget::NotFound(path.to_path_buf());
    }
    if path.is_dir() {
        ResolvedTarget::Directory(path.to_path_buf())
    } else {
        ResolvedTarget::File(path.to_path_buf())
    }
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn default_start_dir() -> PathBuf {
    user_home_dir()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Normalizes pasted paths: trims whitespace and matching shell quotes, decodes
/// `file://` URLs, expands `~` / `~/...`, and resolves relative paths against `base_dir`.
fn expand_user_path(raw: &str, base_dir: &Path) -> PathBuf {
    let mut s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    let decoded = strip_file_url(s);
    let trimmed = decoded.trim();
    if trimmed == "~" {
        return user_home_dir().unwrap_or_else(|| PathBuf::from("~"));
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = user_home_dir()
    {
        return home.join(rest);
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() { p } else { base_dir.join(p) }
}

fn read_directory_entries(dir: &Path) -> Result<Vec<FileEntry>, std::io::Error> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let lmeta = fs::symlink_metadata(&path).ok();
        let is_symlink = lmeta.as_ref().is_some_and(|m| m.file_type().is_symlink());
        let meta = if is_symlink {
            fs::metadata(&path).ok().or(lmeta)
        } else {
            lmeta
        };
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let size = meta.as_ref().map_or(0, |m| m.len());
        let is_hidden = name.starts_with('.');
        let size_text = if is_dir {
            String::new()
        } else {
            format_bytes(size)
        };
        let kind_badge = classify_kind_badge(&name, is_dir, is_symlink);
        out.push(FileEntry {
            name,
            full_path: path.to_string_lossy().into_owned(),
            is_dir,
            is_symlink,
            is_hidden,
            size_text,
            kind_badge,
        });
    }
    out.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

fn classify_kind_badge(name: &str, is_dir: bool, is_symlink: bool) -> String {
    if is_dir {
        return if is_symlink { "DIR@" } else { "DIR" }.to_string();
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".vsix") {
        "VSIX".into()
    } else if lower.ends_with(".json") || lower.ends_with(".jsonc") {
        "JSON".into()
    } else if lower.ends_with(".exe") {
        "EXE".into()
    } else if lower.ends_with(".dll") {
        "DLL".into()
    } else if lower.ends_with(".sys") || lower.ends_with(".efi") {
        "PE".into()
    } else if lower.ends_with(".so") || lower.contains(".so.") {
        "SO".into()
    } else if lower.ends_with(".o") || lower.ends_with(".obj") {
        "OBJ".into()
    } else if lower.ends_with(".elf") || lower.ends_with(".bin") {
        "BIN".into()
    } else if is_symlink {
        "LINK".into()
    } else {
        "FILE".into()
    }
}

fn filter_entry_indices(
    all: &[FileEntry],
    query: &str,
    mode: &str,
    show_hidden: bool,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let theme_mode = mode == "theme";
    all.iter()
        .enumerate()
        .filter(|(_, e)| {
            if !show_hidden && e.is_hidden {
                return false;
            }
            if theme_mode && !e.is_dir {
                let lower = e.name.to_ascii_lowercase();
                if !(lower.ends_with(".vsix")
                    || lower.ends_with(".json")
                    || lower.ends_with(".jsonc"))
                {
                    return false;
                }
            }
            q.is_empty() || e.name.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

fn build_places_json() -> String {
    let mut places: Vec<(&str, PathBuf)> = Vec::new();
    if let Some(home) = user_home_dir() {
        let desktop = home.join("Desktop");
        let downloads = home.join("Downloads");
        places.push(("Home", home));
        if desktop.is_dir() {
            places.push(("Desktop", desktop));
        }
        if downloads.is_dir() {
            places.push(("Downloads", downloads));
        }
    }
    if let Ok(cwd) = std::env::current_dir()
        && !places.iter().any(|(_, p)| p == &cwd)
    {
        places.push(("Working Dir", cwd));
    }
    #[cfg(not(windows))]
    {
        for (label, raw) in [
            ("/usr/bin", "/usr/bin"),
            ("/usr/lib", "/usr/lib"),
            ("Root /", "/"),
        ] {
            let p = PathBuf::from(raw);
            if p.is_dir() {
                places.push((label, p));
            }
        }
    }
    #[cfg(windows)]
    {
        for (label, raw) in [("C:\\", "C:\\"), ("System32", "C:\\Windows\\System32")] {
            let p = PathBuf::from(raw);
            if p.is_dir() {
                places.push((label, p));
            }
        }
    }

    let items: Vec<serde_json::Value> = places
        .into_iter()
        .map(|(label, p)| {
            serde_json::json!({
                "label": label,
                "path": p.to_string_lossy(),
            })
        })
        .collect();
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_user_path_handles_quotes_urls_and_relative_paths() {
        let base = Path::new("/tmp/base");
        assert_eq!(
            expand_user_path("\"/usr/bin/true\"", base),
            PathBuf::from("/usr/bin/true")
        );
        assert_eq!(
            expand_user_path("'/usr/lib/7zip/7z'", base),
            PathBuf::from("/usr/lib/7zip/7z")
        );
        assert_eq!(
            expand_user_path("file:///tmp/my%20bin", base),
            PathBuf::from("/tmp/my bin")
        );
        assert_eq!(
            expand_user_path("sub/app", base),
            PathBuf::from("/tmp/base/sub/app")
        );
    }

    #[test]
    fn read_filter_and_classify_work_on_temp_directory() {
        let dir = std::env::temp_dir().join(format!("fulg-file-browser-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("alpha_dir")).expect("create subdir");
        fs::write(dir.join(".hidden_bin"), b"1234").expect("write hidden");
        fs::write(dir.join("sample.exe"), b"MZ").expect("write exe");
        fs::write(dir.join("theme.vsix"), b"PK").expect("write vsix");

        let entries = read_directory_entries(&dir).expect("read dir");
        // Directories must come before files.
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "alpha_dir");

        // Hidden files excluded by default, included when toggled.
        let vis_default = filter_entry_indices(&entries, "", "binary", false);
        assert_eq!(vis_default.len(), 3);
        let vis_hidden = filter_entry_indices(&entries, "", "binary", true);
        assert_eq!(vis_hidden.len(), 4);

        // Theme mode keeps directories + .vsix/.json/.jsonc only.
        let vis_theme = filter_entry_indices(&entries, "", "theme", false);
        assert_eq!(vis_theme.len(), 2);
        assert!(vis_theme.iter().any(|&i| entries[i].name == "theme.vsix"));

        // Substring query filters case-insensitively.
        let vis_q = filter_entry_indices(&entries, "EXE", "binary", false);
        assert_eq!(vis_q.len(), 1);
        assert_eq!(entries[vis_q[0]].name, "sample.exe");

        // Target classification distinguishes dir, file, and missing.
        assert_eq!(
            classify_resolved_path(&dir.join("alpha_dir")),
            ResolvedTarget::Directory(dir.join("alpha_dir"))
        );
        assert_eq!(
            classify_resolved_path(&dir.join("sample.exe")),
            ResolvedTarget::File(dir.join("sample.exe"))
        );
        assert!(matches!(
            classify_resolved_path(&dir.join("does_not_exist")),
            ResolvedTarget::NotFound(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
