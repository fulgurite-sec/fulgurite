// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Index-filtered virtualized `QAbstractListModel`s for Strings and Symbols:
//! - `StringsListModel` (ASCII / UTF-16LE / UTF-16BE with xref counts)
//! - `SymbolsListModel` (Imports / Exports / Functions / Static / Dynamic)
//!
//! Both models filter and sort an index vector (`Vec<usize>`) into the backing
//! `Vec` so filtering tens of thousands of rows never clones string payloads.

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
        // ==================== StringsListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, total_count)]
        #[qproperty(i32, filtered_count)]
        #[qproperty(QString, encoding_filter)]
        #[qproperty(QString, sort_mode)]
        type StringsListModel = super::StringsListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut StringsListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut StringsListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &StringsListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &StringsListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &StringsListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut StringsListModel>);

        #[qinvokable]
        fn apply_filter(self: Pin<&mut StringsListModel>, query: QString);

        #[qinvokable]
        fn apply_encoding(self: Pin<&mut StringsListModel>, enc: QString);

        #[qinvokable]
        fn apply_sort(self: Pin<&mut StringsListModel>, mode: QString);

        // ==================== SymbolsListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, total_count)]
        #[qproperty(i32, filtered_count)]
        #[qproperty(QString, category_filter)]
        #[qproperty(QString, sort_mode)]
        type SymbolsListModel = super::SymbolsListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut SymbolsListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut SymbolsListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &SymbolsListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &SymbolsListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &SymbolsListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut SymbolsListModel>);

        #[qinvokable]
        fn apply_filter(self: Pin<&mut SymbolsListModel>, query: QString);

        #[qinvokable]
        fn apply_category(self: Pin<&mut SymbolsListModel>, category: QString);

        #[qinvokable]
        fn apply_sort(self: Pin<&mut SymbolsListModel>, mode: QString);
    }
}

use crate::hub::{StringRowData, SymbolRowData, hub};
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use fg_service::strings::{StringEncoding, StringEntry};
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_i32(v: i32) -> QVariant {
    QVariant::from(&v)
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

/// Converts extracted `fg_service::strings::StringEntry` items into compact
/// [`StringRowData`] records for `AppHub`.
#[must_use]
pub fn build_string_rows(entries: Vec<StringEntry>) -> Vec<StringRowData> {
    entries
        .into_iter()
        .map(|s| {
            let (encoding_id, encoding_label) = match s.encoding {
                StringEncoding::Ascii => ("ascii", "ASCII"),
                StringEncoding::Utf16Le => ("utf16le", "UTF-16LE"),
                StringEncoding::Utf16Be => ("utf16be", "UTF-16BE"),
            };
            StringRowData {
                va: s.va.0,
                va_hex: format!("0x{:x}", s.va.0),
                file_offset_hex: format!("0x{:x}", s.file_offset.0),
                file_offset_query: format!("off:0x{:x}", s.file_offset.0),
                byte_len: s.byte_len,
                len_text: format!("{} B", s.byte_len),
                encoding_id,
                encoding_label,
                section: s.section.unwrap_or_else(|| "—".to_string()),
                text: s.text,
                xref_count: s.xref_count,
                first_xref_hex: s
                    .first_xref
                    .map(|va| format!("0x{:x}", va.0))
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// Computes filtered and sorted row indices into `rows` without cloning text.
#[must_use]
pub fn filter_string_indices(
    rows: &[StringRowData],
    query: &str,
    encoding: &str,
    sort_mode: &str,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            if encoding != "all" && r.encoding_id != encoding {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            r.text.to_ascii_lowercase().contains(&q)
                || r.va_hex.to_ascii_lowercase().contains(&q)
                || r.section.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect();

    match sort_mode {
        "xrefs" => out.sort_by(|&a, &b| {
            rows[b]
                .xref_count
                .cmp(&rows[a].xref_count)
                .then_with(|| rows[a].va.cmp(&rows[b].va))
        }),
        "len" => out.sort_by(|&a, &b| {
            rows[b]
                .byte_len
                .cmp(&rows[a].byte_len)
                .then_with(|| rows[a].va.cmp(&rows[b].va))
        }),
        _ => out.sort_by_key(|&i| rows[i].va),
    }
    out
}

/// Computes filtered and sorted row indices into `rows` without cloning symbol strings.
#[must_use]
pub fn filter_symbol_indices(
    rows: &[SymbolRowData],
    query: &str,
    category: &str,
    sort_mode: &str,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            let cat_ok = match category {
                "imports" => r.is_import,
                "exports" => r.is_export,
                "functions" => r.is_func,
                "static" => r.is_static,
                "dynamic" => r.is_dynamic,
                _ => true,
            };
            if !cat_ok {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            r.name.to_ascii_lowercase().contains(&q)
                || r.va_hex.to_ascii_lowercase().contains(&q)
                || r.detail.to_ascii_lowercase().contains(&q)
                || r.table_label.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect();

    match sort_mode {
        "name" => out.sort_by(|&a, &b| {
            rows[a]
                .name
                .to_ascii_lowercase()
                .cmp(&rows[b].name.to_ascii_lowercase())
                .then_with(|| rows[a].va.cmp(&rows[b].va))
        }),
        "size" => out.sort_by(|&a, &b| {
            rows[b]
                .size
                .cmp(&rows[a].size)
                .then_with(|| rows[a].va.cmp(&rows[b].va))
        }),
        _ => out.sort_by(|&a, &b| {
            rows[a]
                .va
                .cmp(&rows[b].va)
                .then_with(|| rows[a].name.cmp(&rows[b].name))
        }),
    }
    out
}

// ==================== StringsListModel ====================

pub struct StringsListModelRust {
    total_count: i32,
    filtered_count: i32,
    encoding_filter: QString,
    sort_mode: QString,
    query: String,
    all_rows: Vec<StringRowData>,
    visible: Vec<usize>,
}

impl Default for StringsListModelRust {
    fn default() -> Self {
        Self {
            total_count: 0,
            filtered_count: 0,
            encoding_filter: QString::from("all"),
            sort_mode: QString::from("va"),
            query: String::new(),
            all_rows: Vec::new(),
            visible: Vec::new(),
        }
    }
}

impl qobject::StringsListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().visible.len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(pos) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(&idx) = self.rust().visible.get(pos) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().all_rows.get(idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(&r.va_hex),
            1 => qvar_str(&r.file_offset_hex),
            2 => qvar_str(&r.file_offset_query),
            3 => qvar_str(&r.len_text),
            4 => qvar_str(r.encoding_label),
            5 => qvar_str(&r.section),
            6 => qvar_str(&r.text),
            7 => qvar_i32(r.xref_count as i32),
            8 => qvar_str(&r.first_xref_hex),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 1, QByteArray::from("fileOffsetHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("fileOffsetQuery"));
        roles.insert(USER_ROLE + 3, QByteArray::from("lenText"));
        roles.insert(USER_ROLE + 4, QByteArray::from("encodingLabel"));
        roles.insert(USER_ROLE + 5, QByteArray::from("section"));
        roles.insert(USER_ROLE + 6, QByteArray::from("text"));
        roles.insert(USER_ROLE + 7, QByteArray::from("xrefCount"));
        roles.insert(USER_ROLE + 8, QByteArray::from("firstXrefHex"));
        roles
    }

    fn rebuild_visible(mut self: Pin<&mut Self>) {
        let visible = {
            let r = self.rust();
            filter_string_indices(
                &r.all_rows,
                &r.query,
                &r.encoding_filter.to_string(),
                &r.sort_mode.to_string(),
            )
        };
        let filtered = visible.len() as i32;
        let total = self.rust().all_rows.len() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().visible = visible;
        self.as_mut().end_reset_model();
        self.as_mut().set_total_count(total);
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let rows = hub().strings.lock().map(|g| g.clone()).unwrap_or_default();
        self.as_mut().rust_mut().all_rows = rows;
        self.as_mut().rebuild_visible();
    }

    pub fn apply_filter(mut self: Pin<&mut Self>, query: QString) {
        let next = query.to_string();
        if self.rust().query == next {
            return;
        }
        self.as_mut().rust_mut().query = next;
        self.as_mut().rebuild_visible();
    }

    pub fn apply_encoding(mut self: Pin<&mut Self>, enc: QString) {
        let next = match enc.to_string().as_str() {
            "ascii" => "ascii",
            "utf16le" => "utf16le",
            "utf16be" => "utf16be",
            _ => "all",
        };
        if self.encoding_filter().to_string() == next {
            return;
        }
        self.as_mut().set_encoding_filter(QString::from(next));
        self.as_mut().rebuild_visible();
    }

    pub fn apply_sort(mut self: Pin<&mut Self>, mode: QString) {
        let next = match mode.to_string().as_str() {
            "xrefs" => "xrefs",
            "len" => "len",
            _ => "va",
        };
        if self.sort_mode().to_string() == next {
            return;
        }
        self.as_mut().set_sort_mode(QString::from(next));
        self.as_mut().rebuild_visible();
    }
}

// ==================== SymbolsListModel ====================

pub struct SymbolsListModelRust {
    total_count: i32,
    filtered_count: i32,
    category_filter: QString,
    sort_mode: QString,
    query: String,
    all_rows: Vec<SymbolRowData>,
    visible: Vec<usize>,
}

impl Default for SymbolsListModelRust {
    fn default() -> Self {
        Self {
            total_count: 0,
            filtered_count: 0,
            category_filter: QString::from("all"),
            sort_mode: QString::from("va"),
            query: String::new(),
            all_rows: Vec::new(),
            visible: Vec::new(),
        }
    }
}

impl qobject::SymbolsListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().visible.len() as i32
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(pos) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(&idx) = self.rust().visible.get(pos) else {
            return QVariant::default();
        };
        let Some(r) = self.rust().all_rows.get(idx) else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => qvar_str(&r.name),
            1 => qvar_str(&r.va_hex),
            2 => qvar_str(&r.size_text),
            3 => qvar_str(r.table_label),
            4 => qvar_str(r.category),
            5 => qvar_str(r.kind_label),
            6 => qvar_str(r.binding_label),
            7 => qvar_str(&r.detail),
            8 => qvar_bool(r.va != 0),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("name"));
        roles.insert(USER_ROLE + 1, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("sizeText"));
        roles.insert(USER_ROLE + 3, QByteArray::from("tableLabel"));
        roles.insert(USER_ROLE + 4, QByteArray::from("category"));
        roles.insert(USER_ROLE + 5, QByteArray::from("kindLabel"));
        roles.insert(USER_ROLE + 6, QByteArray::from("bindingLabel"));
        roles.insert(USER_ROLE + 7, QByteArray::from("detail"));
        roles.insert(USER_ROLE + 8, QByteArray::from("canJump"));
        roles
    }

    fn rebuild_visible(mut self: Pin<&mut Self>) {
        let visible = {
            let r = self.rust();
            filter_symbol_indices(
                &r.all_rows,
                &r.query,
                &r.category_filter.to_string(),
                &r.sort_mode.to_string(),
            )
        };
        let filtered = visible.len() as i32;
        let total = self.rust().all_rows.len() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().visible = visible;
        self.as_mut().end_reset_model();
        self.as_mut().set_total_count(total);
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let rows = hub().symbols.lock().map(|g| g.clone()).unwrap_or_default();
        self.as_mut().rust_mut().all_rows = rows;
        self.as_mut().rebuild_visible();
    }

    pub fn apply_filter(mut self: Pin<&mut Self>, query: QString) {
        let next = query.to_string();
        if self.rust().query == next {
            return;
        }
        self.as_mut().rust_mut().query = next;
        self.as_mut().rebuild_visible();
    }

    pub fn apply_category(mut self: Pin<&mut Self>, category: QString) {
        let next = match category.to_string().as_str() {
            "imports" => "imports",
            "exports" => "exports",
            "functions" => "functions",
            "static" => "static",
            "dynamic" => "dynamic",
            _ => "all",
        };
        if self.category_filter().to_string() == next {
            return;
        }
        self.as_mut().set_category_filter(QString::from(next));
        self.as_mut().rebuild_visible();
    }

    pub fn apply_sort(mut self: Pin<&mut Self>, mode: QString) {
        let next = match mode.to_string().as_str() {
            "name" => "name",
            "size" => "size",
            _ => "va",
        };
        if self.sort_mode().to_string() == next {
            return;
        }
        self.as_mut().set_sort_mode(QString::from(next));
        self.as_mut().rebuild_visible();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_service::core::{FileOffset, Va};

    fn sample_strings() -> Vec<StringRowData> {
        build_string_rows(vec![
            StringEntry {
                va: Va(0x402000),
                file_offset: FileOffset(0x2000),
                byte_len: 12,
                encoding: StringEncoding::Ascii,
                section: Some(".rodata".into()),
                text: "Usage: fulg".into(),
                xref_count: 3,
                first_xref: Some(Va(0x401050)),
            },
            StringEntry {
                va: Va(0x402080),
                file_offset: FileOffset(0x2080),
                byte_len: 20,
                encoding: StringEncoding::Utf16Le,
                section: Some(".rdata".into()),
                text: "KERNEL32.dll".into(),
                xref_count: 1,
                first_xref: Some(Va(0x4010a0)),
            },
            StringEntry {
                va: Va(0x402100),
                file_offset: FileOffset(0x2100),
                byte_len: 6,
                encoding: StringEncoding::Utf16Be,
                section: None,
                text: "abc".into(),
                xref_count: 0,
                first_xref: None,
            },
        ])
    }

    fn sample_symbols() -> Vec<SymbolRowData> {
        vec![
            SymbolRowData {
                name: "puts@GLIBC_2.2.5".into(),
                va: 0,
                va_hex: String::new(),
                size: 0,
                size_text: "—".into(),
                table_label: "dynsym",
                category: "import",
                is_import: true,
                is_export: false,
                is_func: true,
                is_static: false,
                is_dynamic: true,
                kind_label: "FUNC",
                binding_label: "GLOBAL",
                detail: "libc.so.6".into(),
            },
            SymbolRowData {
                name: "main".into(),
                va: 0x401100,
                va_hex: "0x401100".into(),
                size: 128,
                size_text: "128 B".into(),
                table_label: "symtab",
                category: "func",
                is_import: false,
                is_export: false,
                is_func: true,
                is_static: true,
                is_dynamic: false,
                kind_label: "FUNC",
                binding_label: "GLOBAL",
                detail: String::new(),
            },
            SymbolRowData {
                name: "exported_api".into(),
                va: 0x401200,
                va_hex: "0x401200".into(),
                size: 64,
                size_text: "64 B".into(),
                table_label: "Exports",
                category: "export",
                is_import: false,
                is_export: true,
                is_func: true,
                is_static: false,
                is_dynamic: true,
                kind_label: "FUNC",
                binding_label: "GLOBAL",
                detail: "#1".into(),
            },
        ]
    }

    #[test]
    fn string_filter_encoding_and_sort_work_without_cloning() {
        let rows = sample_strings();
        assert_eq!(filter_string_indices(&rows, "", "all", "va"), vec![0, 1, 2]);
        assert_eq!(filter_string_indices(&rows, "", "utf16le", "va"), vec![1]);
        assert_eq!(filter_string_indices(&rows, "kernel", "all", "va"), vec![1]);
        assert_eq!(
            filter_string_indices(&rows, "", "all", "xrefs"),
            vec![0, 1, 2]
        );
        assert_eq!(
            filter_string_indices(&rows, "", "all", "len"),
            vec![1, 0, 2]
        );
    }

    #[test]
    fn symbol_filter_category_and_sort_work() {
        let rows = sample_symbols();
        assert_eq!(filter_symbol_indices(&rows, "", "imports", "va"), vec![0]);
        assert_eq!(filter_symbol_indices(&rows, "", "exports", "va"), vec![2]);
        assert_eq!(filter_symbol_indices(&rows, "", "static", "va"), vec![1]);
        assert_eq!(filter_symbol_indices(&rows, "libc", "all", "va"), vec![0]);
        assert_eq!(
            filter_symbol_indices(&rows, "", "all", "size"),
            vec![1, 2, 0]
        );
        assert_eq!(
            filter_symbol_indices(&rows, "", "all", "name"),
            vec![2, 1, 0]
        );
    }
}
