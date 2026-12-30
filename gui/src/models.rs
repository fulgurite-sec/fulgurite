// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Virtualized `QAbstractListModel` subclasses in pure Rust (`cxx-qt 0.10`):
//! - `FunctionListModel` (searchable/sortable functions sidebar)
//! - `DisasmListModel` (virtualized linear disassembly with theme-reactive RichText)
//! - `IrListModel` (virtualized LIR/MIR listing with exact provenance cursor sync)
//! - `ThemeListModel` (24 built-in + user-installed themes)
//! - `StoreSearchModel` (Open VSX theme search results)
//! - `CommandListModel` (`Ctrl+K` fuzzy command/function/theme palette)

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
        // ==================== FunctionListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, total_count)]
        #[qproperty(i32, filtered_count)]
        #[qproperty(QString, sort_mode)]
        type FunctionListModel = super::FunctionListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut FunctionListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut FunctionListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &FunctionListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &FunctionListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &FunctionListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut FunctionListModel>);

        #[qinvokable]
        fn set_filter(self: Pin<&mut FunctionListModel>, query: QString);

        #[qinvokable]
        fn set_sort(self: Pin<&mut FunctionListModel>, mode: QString);

        #[qinvokable]
        fn set_selected_va(self: Pin<&mut FunctionListModel>, va_hex: QString);

        // ==================== DisasmListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type DisasmListModel = super::DisasmListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut DisasmListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut DisasmListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &DisasmListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &DisasmListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &DisasmListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut DisasmListModel>);

        #[qinvokable]
        fn rehighlight(self: Pin<&mut DisasmListModel>);

        #[qinvokable]
        fn set_cursor_va(self: Pin<&mut DisasmListModel>, va_hex: QString) -> i32;

        #[qinvokable]
        fn step_cursor_va(self: &DisasmListModel, delta: i32) -> QString;

        #[qinvokable]
        fn find_next(
            self: &DisasmListModel,
            query: QString,
            start_row: i32,
            backwards: bool,
        ) -> i32;

        #[qinvokable]
        fn count_matches(self: &DisasmListModel, query: QString) -> i32;

        #[qinvokable]
        fn va_at_row(self: &DisasmListModel, row: i32) -> QString;

        #[qinvokable]
        fn selected_copy_text(self: &DisasmListModel) -> QString;

        // ==================== IrListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type IrListModel = super::IrListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut IrListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut IrListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &IrListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &IrListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &IrListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut IrListModel>);

        #[qinvokable]
        fn rehighlight(self: Pin<&mut IrListModel>);

        #[qinvokable]
        fn set_linked_va(self: Pin<&mut IrListModel>, va_hex: QString) -> i32;

        #[qinvokable]
        fn find_next(self: &IrListModel, query: QString, start_row: i32, backwards: bool) -> i32;

        #[qinvokable]
        fn count_matches(self: &IrListModel, query: QString) -> i32;

        #[qinvokable]
        fn origin_va_at_row(self: &IrListModel, row: i32) -> QString;

        // ==================== ThemeListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type ThemeListModel = super::ThemeListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut ThemeListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut ThemeListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &ThemeListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &ThemeListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &ThemeListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut ThemeListModel>);

        #[qinvokable]
        fn set_filter(self: Pin<&mut ThemeListModel>, query: QString, kind_filter: QString);

        // ==================== StoreSearchModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type StoreSearchModel = super::StoreSearchModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut StoreSearchModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut StoreSearchModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &StoreSearchModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &StoreSearchModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &StoreSearchModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut StoreSearchModel>);

        // ==================== CommandListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type CommandListModel = super::CommandListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut CommandListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut CommandListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &CommandListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &CommandListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &CommandListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn rebuild(self: Pin<&mut CommandListModel>, query: QString);
    }

    impl cxx_qt::Initialize for ThemeListModel {}
    impl cxx_qt::Initialize for CommandListModel {}
}

use crate::highlight::{DisasmRowData, IrRowData, render_disasm_html, render_ir_html};
use crate::hub::{CommandRowData, FunctionRowData, hub};
use crate::keybinds::KeybindPreset;
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use fg_theme::openvsx::OpenVsxEntry;
use fg_theme::{Theme, ThemeKind, ThemeSource};
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn parse_va_hex(s: &str) -> u64 {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16).unwrap_or(0)
}

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

// ============================================================================
// 1. FunctionListModel
// ============================================================================

pub struct FunctionListModelRust {
    total_count: i32,
    filtered_count: i32,
    sort_mode: QString,
    all: Vec<FunctionRowData>,
    visible: Vec<usize>,
    filter_query: String,
    selected_va: u64,
}

impl Default for FunctionListModelRust {
    fn default() -> Self {
        Self {
            total_count: 0,
            filtered_count: 0,
            sort_mode: QString::from("addr"),
            all: Vec::new(),
            visible: Vec::new(),
            filter_query: String::new(),
            selected_va: 0,
        }
    }
}

impl FunctionListModelRust {
    fn rebuild_indices(&mut self) {
        let q = self.filter_query.trim().to_ascii_lowercase();
        self.visible.clear();
        for (idx, item) in self.all.iter().enumerate() {
            if q.is_empty()
                || item.display_name.to_ascii_lowercase().contains(&q)
                || item.entry_hex.to_ascii_lowercase().contains(&q)
            {
                self.visible.push(idx);
            }
        }
        let sort = self.sort_mode.to_string();
        match sort.as_str() {
            "size" => self.visible.sort_by(|&a, &b| {
                self.all[b]
                    .size_bytes
                    .cmp(&self.all[a].size_bytes)
                    .then_with(|| self.all[a].entry.cmp(&self.all[b].entry))
            }),
            "conf" => self.visible.sort_by(|&a, &b| {
                self.all[b]
                    .confidence
                    .total_cmp(&self.all[a].confidence)
                    .then_with(|| self.all[a].entry.cmp(&self.all[b].entry))
            }),
            _ => self.visible.sort_by_key(|&i| self.all[i].entry),
        }
    }
}

impl qobject::FunctionListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().visible.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("entryHex"));
        roles.insert(USER_ROLE + 1, QByteArray::from("displayName"));
        roles.insert(USER_ROLE + 2, QByteArray::from("sizeText"));
        roles.insert(USER_ROLE + 3, QByteArray::from("blocksText"));
        roles.insert(USER_ROLE + 4, QByteArray::from("confidenceText"));
        roles.insert(USER_ROLE + 5, QByteArray::from("confidenceTier"));
        roles.insert(USER_ROLE + 6, QByteArray::from("isNoReturn"));
        roles.insert(USER_ROLE + 7, QByteArray::from("isUnresolved"));
        roles.insert(USER_ROLE + 8, QByteArray::from("foundBy"));
        roles.insert(USER_ROLE + 9, QByteArray::from("isSelected"));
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
            x if x == USER_ROLE => qvar_str(&item.entry_hex),
            x if x == USER_ROLE + 1 => qvar_str(&item.display_name),
            x if x == USER_ROLE + 2 => qvar_str(&item.size_text),
            x if x == USER_ROLE + 3 => qvar_str(&item.blocks_text),
            x if x == USER_ROLE + 4 => qvar_str(&item.confidence_text),
            x if x == USER_ROLE + 5 => qvar_str(item.confidence_tier),
            x if x == USER_ROLE + 6 => qvar_bool(item.is_no_return),
            x if x == USER_ROLE + 7 => qvar_bool(item.is_unresolved),
            x if x == USER_ROLE + 8 => qvar_str(&item.found_by),
            x if x == USER_ROLE + 9 => qvar_bool(item.entry == r.selected_va),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub()
            .functions
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let selected = hub().selected_function_va.lock().map(|g| *g).unwrap_or(0);
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.all = snapshot;
            r.selected_va = selected;
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let total = self.rust().all.len() as i32;
        let filtered = self.rust().visible.len() as i32;
        self.as_mut().set_total_count(total);
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn set_filter(mut self: Pin<&mut Self>, query: QString) {
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.filter_query = query.to_string();
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let filtered = self.rust().visible.len() as i32;
        self.as_mut().set_filtered_count(filtered);
    }

    pub fn set_sort(mut self: Pin<&mut Self>, mode: QString) {
        self.as_mut().set_sort_mode(mode);
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rebuild_indices();
        self.as_mut().end_reset_model();
    }

    pub fn set_selected_va(mut self: Pin<&mut Self>, va_hex: QString) {
        let va = parse_va_hex(&va_hex.to_string());
        if self.rust().selected_va == va {
            return;
        }
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().selected_va = va;
        self.as_mut().end_reset_model();
    }
}

// ============================================================================
// 2. DisasmListModel
// ============================================================================

#[derive(Default)]
pub struct DisasmListModelRust {
    row_total: i32,
    rows: Vec<DisasmRowData>,
    rendered_html: Vec<String>,
    cursor_va: u64,
}

impl DisasmListModelRust {
    fn rebuild_html(&mut self) {
        let pal = hub()
            .palette
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fg_theme::default_theme().palette);
        self.rendered_html = self
            .rows
            .iter()
            .map(|r| render_disasm_html(r, &pal))
            .collect();
    }
}

impl qobject::DisasmListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("rowKind"));
        roles.insert(USER_ROLE + 1, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("bytesHex"));
        roles.insert(USER_ROLE + 3, QByteArray::from("richText"));
        roles.insert(USER_ROLE + 4, QByteArray::from("plainText"));
        roles.insert(USER_ROLE + 5, QByteArray::from("isSelected"));
        roles.insert(USER_ROLE + 6, QByteArray::from("overlapsLabel"));
        roles.insert(USER_ROLE + 7, QByteArray::from("targetVaHex"));
        roles.insert(USER_ROLE + 8, QByteArray::from("hasTarget"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let r = self.rust();
        let Some(item) = r.rows.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(item.row_kind),
            x if x == USER_ROLE + 1 => {
                if item.row_kind == "insn" || item.row_kind == "bad" {
                    qvar_str(&format!("0x{:x}", item.va))
                } else {
                    qvar_str("")
                }
            }
            x if x == USER_ROLE + 2 => qvar_str(&item.bytes_hex),
            x if x == USER_ROLE + 3 => {
                let html = r.rendered_html.get(row).map_or("", String::as_str);
                qvar_str(html)
            }
            x if x == USER_ROLE + 4 => qvar_str(&item.plain_text),
            x if x == USER_ROLE + 5 => {
                qvar_bool(item.row_kind == "insn" && item.va == r.cursor_va && r.cursor_va != 0)
            }
            x if x == USER_ROLE + 6 => qvar_bool(item.overlaps_label),
            x if x == USER_ROLE + 7 => match item.target_va {
                Some(t) => qvar_str(&format!("0x{t:x}")),
                None => qvar_str(""),
            },
            x if x == USER_ROLE + 8 => qvar_bool(item.target_va.is_some()),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub()
            .disasm_rows
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let cursor = hub().cursor_va.lock().map(|g| *g).unwrap_or(0);
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.rows = snapshot;
            r.cursor_va = cursor;
            r.rebuild_html();
        }
        self.as_mut().end_reset_model();
        let total = self.rust().rows.len() as i32;
        self.as_mut().set_row_total(total);
    }

    pub fn rehighlight(mut self: Pin<&mut Self>) {
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rebuild_html();
        self.as_mut().end_reset_model();
    }

    pub fn set_cursor_va(mut self: Pin<&mut Self>, va_hex: QString) -> i32 {
        let va = parse_va_hex(&va_hex.to_string());
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().cursor_va = va;
        self.as_mut().end_reset_model();
        self.rust()
            .rows
            .iter()
            .position(|row| row.row_kind == "insn" && row.va == va)
            .map_or(-1, |i| i as i32)
    }

    pub fn step_cursor_va(&self, delta: i32) -> QString {
        let r = self.rust();
        match step_disasm_va(&r.rows, r.cursor_va, delta) {
            Some(va) => QString::from(format!("0x{va:x}").as_str()),
            None => QString::from(""),
        }
    }

    pub fn find_next(&self, query: QString, start_row: i32, backwards: bool) -> i32 {
        find_disasm_row(&self.rust().rows, &query.to_string(), start_row, backwards)
    }

    pub fn count_matches(&self, query: QString) -> i32 {
        count_disasm_matches(&self.rust().rows, &query.to_string())
    }

    pub fn va_at_row(&self, row: i32) -> QString {
        let Ok(idx) = usize::try_from(row) else {
            return QString::from("");
        };
        let Some(item) = self.rust().rows.get(idx) else {
            return QString::from("");
        };
        if item.row_kind == "insn" || item.row_kind == "bad" {
            QString::from(format!("0x{:x}", item.va).as_str())
        } else {
            QString::from("")
        }
    }

    pub fn selected_copy_text(&self) -> QString {
        let r = self.rust();
        if r.cursor_va == 0 {
            return QString::from("");
        }
        if let Some(item) = r
            .rows
            .iter()
            .find(|row| (row.row_kind == "insn" || row.row_kind == "bad") && row.va == r.cursor_va)
        {
            QString::from(format!("0x{:x}  {}", item.va, item.plain_text).as_str())
        } else {
            QString::from("")
        }
    }
}

fn disasm_row_matches(row: &DisasmRowData, q_lower: &str) -> bool {
    if row.plain_text.to_ascii_lowercase().contains(q_lower)
        || row.bytes_hex.to_ascii_lowercase().contains(q_lower)
    {
        return true;
    }
    if row.row_kind == "insn" || row.row_kind == "bad" {
        let va_str = format!("0x{:x}", row.va);
        if va_str.contains(q_lower) {
            return true;
        }
    }
    false
}

fn find_disasm_row(rows: &[DisasmRowData], query: &str, start_row: i32, backwards: bool) -> i32 {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || rows.is_empty() {
        return -1;
    }
    let len = rows.len();
    for step in 0..len {
        let idx = if backwards {
            let base = if start_row < 0 {
                len - 1
            } else {
                (start_row as usize).min(len - 1)
            };
            (base + len - (step % len)) % len
        } else {
            let base = if start_row < 0 {
                0
            } else {
                (start_row as usize) % len
            };
            (base + step) % len
        };
        if disasm_row_matches(&rows[idx], &q) {
            return idx as i32;
        }
    }
    -1
}

fn count_disasm_matches(rows: &[DisasmRowData], query: &str) -> i32 {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return 0;
    }
    rows.iter().filter(|r| disasm_row_matches(r, &q)).count() as i32
}

fn step_disasm_va(rows: &[DisasmRowData], cursor_va: u64, delta: i32) -> Option<u64> {
    if delta == 0 || rows.is_empty() {
        return None;
    }
    let cur_idx = rows
        .iter()
        .position(|r| (r.row_kind == "insn" || r.row_kind == "bad") && r.va == cursor_va);
    match cur_idx {
        Some(idx) if delta > 0 => rows[idx + 1..]
            .iter()
            .find(|r| r.row_kind == "insn" || r.row_kind == "bad")
            .map(|r| r.va),
        Some(idx) => rows[..idx]
            .iter()
            .rev()
            .find(|r| r.row_kind == "insn" || r.row_kind == "bad")
            .map(|r| r.va),
        None => rows
            .iter()
            .find(|r| r.row_kind == "insn" || r.row_kind == "bad")
            .map(|r| r.va),
    }
}

// ============================================================================
// 3. IrListModel
// ============================================================================

#[derive(Default)]
pub struct IrListModelRust {
    row_total: i32,
    rows: Vec<IrRowData>,
    rendered_html: Vec<String>,
    linked_va: u64,
}

impl IrListModelRust {
    fn rebuild_html(&mut self) {
        let pal = hub()
            .palette
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fg_theme::default_theme().palette);
        let show_origins = hub().ir_show_origins.lock().map(|g| *g).unwrap_or(false);
        self.rendered_html = self
            .rows
            .iter()
            .map(|r| render_ir_html(r, &pal, show_origins))
            .collect();
    }
}

impl qobject::IrListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("rowKind"));
        roles.insert(USER_ROLE + 1, QByteArray::from("richText"));
        roles.insert(USER_ROLE + 2, QByteArray::from("plainText"));
        roles.insert(USER_ROLE + 3, QByteArray::from("originVaHex"));
        roles.insert(USER_ROLE + 4, QByteArray::from("originBadge"));
        roles.insert(USER_ROLE + 5, QByteArray::from("isLinked"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let r = self.rust();
        let Some(item) = r.rows.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(item.row_kind),
            x if x == USER_ROLE + 1 => {
                let html = r.rendered_html.get(row).map_or("", String::as_str);
                qvar_str(html)
            }
            x if x == USER_ROLE + 2 => qvar_str(&item.code_text),
            x if x == USER_ROLE + 3 => match item.primary_va {
                Some(va) => qvar_str(&format!("@0x{va:x}")),
                None => qvar_str(""),
            },
            x if x == USER_ROLE + 4 => qvar_str(&item.origin_badge),
            x if x == USER_ROLE + 5 => {
                let linked = r.linked_va != 0
                    && item.row_kind == "inst"
                    && item.origin_vas.contains(&r.linked_va);
                qvar_bool(linked)
            }
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub().ir_rows.lock().map(|g| g.clone()).unwrap_or_default();
        let cursor = hub().cursor_va.lock().map(|g| *g).unwrap_or(0);
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.rows = snapshot;
            r.linked_va = cursor;
            r.rebuild_html();
        }
        self.as_mut().end_reset_model();
        let total = self.rust().rows.len() as i32;
        self.as_mut().set_row_total(total);
    }

    pub fn rehighlight(mut self: Pin<&mut Self>) {
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rebuild_html();
        self.as_mut().end_reset_model();
    }

    pub fn set_linked_va(mut self: Pin<&mut Self>, va_hex: QString) -> i32 {
        let va = parse_va_hex(&va_hex.to_string());
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().linked_va = va;
        self.as_mut().end_reset_model();
        self.rust()
            .rows
            .iter()
            .position(|row| row.row_kind == "inst" && row.origin_vas.contains(&va))
            .map_or(-1, |i| i as i32)
    }

    pub fn find_next(&self, query: QString, start_row: i32, backwards: bool) -> i32 {
        find_ir_row(&self.rust().rows, &query.to_string(), start_row, backwards)
    }

    pub fn count_matches(&self, query: QString) -> i32 {
        count_ir_matches(&self.rust().rows, &query.to_string())
    }

    pub fn origin_va_at_row(&self, row: i32) -> QString {
        let Ok(idx) = usize::try_from(row) else {
            return QString::from("");
        };
        let Some(item) = self.rust().rows.get(idx) else {
            return QString::from("");
        };
        match item.primary_va {
            Some(va) => QString::from(format!("0x{va:x}").as_str()),
            None => QString::from(""),
        }
    }
}

fn ir_row_matches(row: &IrRowData, q_lower: &str) -> bool {
    if row.code_text.to_ascii_lowercase().contains(q_lower)
        || row.origin_badge.to_ascii_lowercase().contains(q_lower)
    {
        return true;
    }
    if let Some(va) = row.primary_va
        && format!("0x{va:x}").contains(q_lower)
    {
        return true;
    }
    false
}

fn find_ir_row(rows: &[IrRowData], query: &str, start_row: i32, backwards: bool) -> i32 {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || rows.is_empty() {
        return -1;
    }
    let len = rows.len();
    for step in 0..len {
        let idx = if backwards {
            let base = if start_row < 0 {
                len - 1
            } else {
                (start_row as usize).min(len - 1)
            };
            (base + len - (step % len)) % len
        } else {
            let base = if start_row < 0 {
                0
            } else {
                (start_row as usize) % len
            };
            (base + step) % len
        };
        if ir_row_matches(&rows[idx], &q) {
            return idx as i32;
        }
    }
    -1
}

fn count_ir_matches(rows: &[IrRowData], query: &str) -> i32 {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return 0;
    }
    rows.iter().filter(|r| ir_row_matches(r, &q)).count() as i32
}

// ============================================================================
// 4. ThemeListModel
// ============================================================================

#[derive(Default)]
pub struct ThemeListModelRust {
    row_total: i32,
    all: Vec<Theme>,
    visible: Vec<usize>,
    active_id: String,
    query: String,
    kind_filter: String,
}

impl ThemeListModelRust {
    fn rebuild_indices(&mut self) {
        let q = self.query.trim().to_ascii_lowercase();
        let kf = self.kind_filter.as_str();
        self.visible.clear();
        for (i, t) in self.all.iter().enumerate() {
            let kind_ok = match kf {
                "dark" => t.kind == ThemeKind::Dark,
                "light" => t.kind == ThemeKind::Light,
                _ => true,
            };
            let query_ok = q.is_empty()
                || t.name.to_ascii_lowercase().contains(&q)
                || t.author.to_ascii_lowercase().contains(&q)
                || t.id.contains(&q);
            if kind_ok && query_ok {
                self.visible.push(i);
            }
        }
    }
}

impl cxx_qt::Initialize for qobject::ThemeListModel {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().sync_from_hub();
    }
}

impl qobject::ThemeListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().visible.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("themeId"));
        roles.insert(USER_ROLE + 1, QByteArray::from("name"));
        roles.insert(USER_ROLE + 2, QByteArray::from("author"));
        roles.insert(USER_ROLE + 3, QByteArray::from("kind"));
        roles.insert(USER_ROLE + 4, QByteArray::from("sourceLabel"));
        roles.insert(USER_ROLE + 5, QByteArray::from("isBuiltin"));
        roles.insert(USER_ROLE + 6, QByteArray::from("isActive"));
        roles.insert(USER_ROLE + 7, QByteArray::from("swatchBg"));
        roles.insert(USER_ROLE + 8, QByteArray::from("swatchSurface"));
        roles.insert(USER_ROLE + 9, QByteArray::from("swatchAccent"));
        roles.insert(USER_ROLE + 10, QByteArray::from("swatchFlow"));
        roles.insert(USER_ROLE + 11, QByteArray::from("swatchSym"));
        roles.insert(USER_ROLE + 12, QByteArray::from("swatchImm"));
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
        let t = &r.all[idx];
        let p = &t.palette;
        match role {
            x if x == USER_ROLE => qvar_str(&t.id),
            x if x == USER_ROLE + 1 => qvar_str(&t.name),
            x if x == USER_ROLE + 2 => qvar_str(&t.author),
            x if x == USER_ROLE + 3 => qvar_str(if t.kind == ThemeKind::Dark {
                "dark"
            } else {
                "light"
            }),
            x if x == USER_ROLE + 4 => qvar_str(match t.source {
                ThemeSource::Builtin => "Built-in",
                ThemeSource::VsCodeJson | ThemeSource::VsCodeVsix { .. } => "VS Code",
                ThemeSource::OpenVsx { .. } => "Open VSX",
            }),
            x if x == USER_ROLE + 5 => qvar_bool(matches!(t.source, ThemeSource::Builtin)),
            x if x == USER_ROLE + 6 => qvar_bool(t.id == r.active_id),
            x if x == USER_ROLE + 7 => qvar_str(&p.bg_canvas.to_qt_hex()),
            x if x == USER_ROLE + 8 => qvar_str(&p.bg_surface.to_qt_hex()),
            x if x == USER_ROLE + 9 => qvar_str(&p.accent.to_qt_hex()),
            x if x == USER_ROLE + 10 => qvar_str(&p.syntax_flow.to_qt_hex()),
            x if x == USER_ROLE + 11 => qvar_str(&p.syntax_sym.to_qt_hex()),
            x if x == USER_ROLE + 12 => qvar_str(&p.syntax_imm.to_qt_hex()),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let themes = hub().themes.lock().map(|g| g.clone()).unwrap_or_default();
        let active = hub()
            .active_theme_id
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.all = themes;
            r.active_id = active;
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let total = self.rust().visible.len() as i32;
        self.as_mut().set_row_total(total);
    }

    pub fn set_filter(mut self: Pin<&mut Self>, query: QString, kind_filter: QString) {
        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.query = query.to_string();
            r.kind_filter = kind_filter.to_string();
            r.rebuild_indices();
        }
        self.as_mut().end_reset_model();
        let total = self.rust().visible.len() as i32;
        self.as_mut().set_row_total(total);
    }
}

// ============================================================================
// 5. StoreSearchModel
// ============================================================================

#[derive(Default)]
pub struct StoreSearchModelRust {
    row_total: i32,
    entries: Vec<OpenVsxEntry>,
}

impl qobject::StoreSearchModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().entries.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("namespace"));
        roles.insert(USER_ROLE + 1, QByteArray::from("name"));
        roles.insert(USER_ROLE + 2, QByteArray::from("displayName"));
        roles.insert(USER_ROLE + 3, QByteArray::from("version"));
        roles.insert(USER_ROLE + 4, QByteArray::from("description"));
        roles.insert(USER_ROLE + 5, QByteArray::from("downloadsText"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(e) = self.rust().entries.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(&e.namespace),
            x if x == USER_ROLE + 1 => qvar_str(&e.name),
            x if x == USER_ROLE + 2 => qvar_str(&e.display_name),
            x if x == USER_ROLE + 3 => qvar_str(&e.version),
            x if x == USER_ROLE + 4 => qvar_str(&e.description),
            x if x == USER_ROLE + 5 => qvar_str(&format_downloads(e.download_count)),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let entries = hub()
            .store_entries
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().entries = entries;
        self.as_mut().end_reset_model();
        let total = self.rust().entries.len() as i32;
        self.as_mut().set_row_total(total);
    }
}

fn format_downloads(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M downloads", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K downloads", n as f64 / 1_000.0)
    } else {
        format!("{n} downloads")
    }
}

// ============================================================================
// 6. CommandListModel (Ctrl+K Command Palette)
// ============================================================================

#[derive(Default)]
pub struct CommandListModelRust {
    row_total: i32,
    items: Vec<CommandRowData>,
}

impl cxx_qt::Initialize for qobject::CommandListModel {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().rebuild(QString::from(""));
    }
}

impl qobject::CommandListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().items.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("kind"));
        roles.insert(USER_ROLE + 1, QByteArray::from("title"));
        roles.insert(USER_ROLE + 2, QByteArray::from("subtitle"));
        roles.insert(USER_ROLE + 3, QByteArray::from("shortcut"));
        roles.insert(USER_ROLE + 4, QByteArray::from("actionId"));
        roles.insert(USER_ROLE + 5, QByteArray::from("actionArg"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(item) = self.rust().items.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(item.kind),
            x if x == USER_ROLE + 1 => qvar_str(&item.title),
            x if x == USER_ROLE + 2 => qvar_str(&item.subtitle),
            x if x == USER_ROLE + 3 => qvar_str(&item.shortcut),
            x if x == USER_ROLE + 4 => qvar_str(&item.action_id),
            x if x == USER_ROLE + 5 => qvar_str(&item.action_arg),
            _ => QVariant::default(),
        }
    }

    pub fn rebuild(mut self: Pin<&mut Self>, query: QString) {
        let q = query.to_string();
        let built = build_command_items(&q);
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().items = built;
        self.as_mut().end_reset_model();
        let total = self.rust().items.len() as i32;
        self.as_mut().set_row_total(total);
    }
}

/// Pure-Rust command palette matcher (commands + recovered functions + installed themes).
pub fn build_command_items(query: &str) -> Vec<CommandRowData> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    let preset_id = hub()
        .keybind_preset
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "fulgurite".to_string());
    let kb = KeybindPreset::from_id(&preset_id).map();

    let builtins: &[(&str, &str, &str, &str, &str)] = &[
        (
            "Open Binary...",
            "Load an ELF or PE executable",
            kb.open_binary,
            "open_binary",
            "",
        ),
        (
            "Go to Address or Symbol...",
            "Jump to VA, sub_<hex>, or symbol",
            kb.goto,
            "open_goto",
            "",
        ),
        (
            "Open Binary Overview & Checksec",
            "Inspect mitigations, segments, headers, and anomalies",
            kb.view_overview,
            "set_view",
            "overview",
        ),
        (
            "Browse Strings",
            "Search extracted ASCII and UTF-16 strings with xrefs",
            "",
            "open_strings",
            "",
        ),
        (
            "Browse Symbols / Imports / Exports",
            "Search dynamic, static, import, and export tables",
            "",
            "open_symbols",
            "",
        ),
        (
            "Open Settings & Keybind Presets...",
            "Configure keybinding presets, defaults, and diagnostics",
            kb.settings,
            "open_settings",
            "",
        ),
        (
            "Keybinds: Fulgurite",
            "Switch shortcuts to Fulgurite default preset",
            "",
            "set_keybind_preset",
            "fulgurite",
        ),
        (
            "Keybinds: IDA-like",
            "Switch shortcuts to IDA-like preset (Esc back, Ctrl+Shift+P)",
            "",
            "set_keybind_preset",
            "ida",
        ),
        (
            "Keybinds: Binja-like",
            "Switch shortcuts to Binja-like preset (Ctrl+P palette)",
            "",
            "set_keybind_preset",
            "binja",
        ),
        (
            "Keybinds: Ghidra-like",
            "Switch shortcuts to Ghidra-like preset (L rename, Ctrl+Shift+F xrefs)",
            "",
            "set_keybind_preset",
            "ghidra",
        ),
        (
            "Browse Themes & VS Code Store...",
            "24 built-in themes + Open VSX + .vsix import",
            "",
            "open_themes",
            "",
        ),
        (
            "Import Local .vsix / .json Theme...",
            "Install a VS Code theme file from disk",
            "",
            "import_theme",
            "",
        ),
        (
            "Anonymous Confidence Diagnostics...",
            "Inspect zero-PII payload or change opt-in",
            "",
            "open_diagnostics",
            "",
        ),
        (
            "Toggle Workbench / CFG Graph",
            "Switch between Linear Disassembly and interactive CFG Graph",
            kb.toggle_graph,
            "toggle_graph_view",
            "",
        ),
        (
            "CFG Graph: Assembly Mode",
            "Show decoded assembly instructions inside CFG blocks",
            "",
            "set_graph_content",
            "asm",
        ),
        (
            "CFG Graph: MIR Mode",
            "Show SSA Mid-level IR inside CFG blocks",
            "",
            "set_graph_content",
            "mir",
        ),
        (
            "CFG Graph: Neighborhood Mode",
            "Show N-hop subgraph around cursor (fast for huge functions)",
            "",
            "set_graph_mode",
            "neighborhood",
        ),
        (
            "CFG Graph: Fast Layout",
            "Lay out all blocks without crossing-reduction sweeps",
            "",
            "set_graph_mode",
            "fast",
        ),
        (
            "CFG Graph: Full Sugiyama Layout",
            "Run full layered layout with crossing minimization",
            "",
            "set_graph_mode",
            "full",
        ),
        (
            "Disassembly Syntax: Intel",
            "Switch assembly listing to Intel syntax",
            "",
            "set_syntax",
            "intel",
        ),
        (
            "Disassembly Syntax: AT&T",
            "Switch assembly listing to AT&T syntax",
            "",
            "set_syntax",
            "att",
        ),
        (
            "IR Tier: MIR (Optimized)",
            "Switch IR Inspector to Mid-level IR",
            "",
            "set_ir_tier",
            "mir",
        ),
        (
            "IR Tier: LIR (Raw Lifted)",
            "Switch IR Inspector to Low-level IR",
            "",
            "set_ir_tier",
            "lir",
        ),
        (
            "Toggle SSA Form",
            "Enable or disable SSA form in IR Inspector",
            "",
            "toggle_ssa",
            "",
        ),
        (
            "Toggle Expression Folding",
            "Switch between Flat and Folded IR display",
            "",
            "toggle_fold",
            "",
        ),
        (
            "Toggle IR Provenance Origins",
            "Show or hide pass rewrite origins",
            "",
            "toggle_origins",
            "",
        ),
        (
            "Navigate Back",
            "Return to previous address in history",
            kb.nav_back,
            "nav_back",
            "",
        ),
        (
            "Navigate Forward",
            "Advance to next address in history",
            kb.nav_forward,
            "nav_forward",
            "",
        ),
        (
            "Rename Symbol at Cursor...",
            "Assign a user name in the FactStore",
            kb.rename,
            "open_rename",
            "",
        ),
        (
            "Edit Comment at Cursor...",
            "Attach or clear an inline analyst comment",
            kb.comment,
            "open_comment",
            "",
        ),
        (
            "Reject Current Function...",
            "Stickily reject IsFunction and re-project CFG",
            "",
            "open_reject",
            "",
        ),
        (
            "Undo Last Edit",
            "Revert the most recent rename, comment, or rejection",
            kb.undo,
            "undo_edit",
            "",
        ),
        (
            "Redo Edit",
            "Re-apply the most recently undone edit",
            kb.redo,
            "redo_edit",
            "",
        ),
        (
            "Save Project (SQLite + JSONL)",
            "Persist analysis cache and plain-text user edits",
            kb.save_project,
            "save_project",
            "",
        ),
    ];

    for &(title, sub, shortcut, action_id, arg) in builtins {
        if q.is_empty()
            || title.to_ascii_lowercase().contains(&q)
            || sub.to_ascii_lowercase().contains(&q)
        {
            out.push(CommandRowData {
                kind: "cmd",
                title: title.to_string(),
                subtitle: sub.to_string(),
                shortcut: shortcut.to_string(),
                action_id: action_id.to_string(),
                action_arg: arg.to_string(),
            });
        }
    }

    if let Ok(funcs) = hub().functions.lock() {
        let mut matched = 0usize;
        for f in funcs.iter() {
            if q.is_empty()
                || f.display_name.to_ascii_lowercase().contains(&q)
                || f.entry_hex.to_ascii_lowercase().contains(&q)
            {
                out.push(CommandRowData {
                    kind: "fn",
                    title: f.display_name.clone(),
                    subtitle: format!("{} · {} · {}", f.entry_hex, f.size_text, f.blocks_text),
                    shortcut: f.confidence_text.clone(),
                    action_id: "select_function".to_string(),
                    action_arg: f.entry_hex.clone(),
                });
                matched += 1;
                if matched >= 40 {
                    break;
                }
            }
        }
    }

    if let Ok(themes) = hub().themes.lock() {
        let mut matched = 0usize;
        for t in themes.iter() {
            let label = format!("Theme: {}", t.name);
            if q.is_empty()
                || label.to_ascii_lowercase().contains(&q)
                || t.author.to_ascii_lowercase().contains(&q)
            {
                out.push(CommandRowData {
                    kind: "theme",
                    title: label,
                    subtitle: format!(
                        "{} ({})",
                        t.author,
                        if t.kind == ThemeKind::Dark {
                            "Dark"
                        } else {
                            "Light"
                        }
                    ),
                    shortcut: String::new(),
                    action_id: "select_theme".to_string(),
                    action_arg: t.id.clone(),
                });
                matched += 1;
                if matched >= 24 {
                    break;
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_palette_matches_builtins_and_themes() {
        let all = build_command_items("");
        assert!(all.iter().any(|c| c.action_id == "open_binary"));
        assert!(all.iter().any(|c| c.action_id == "select_theme"));

        let filtered = build_command_items("catppuccin");
        assert!(
            filtered
                .iter()
                .any(|c| c.action_id == "select_theme" && c.action_arg.contains("catppuccin"))
        );
    }

    #[test]
    fn disasm_stepping_and_find_skip_labels_and_wrap() {
        let rows = vec![
            DisasmRowData {
                row_kind: "label",
                va: 0x401000,
                byte_len: 0,
                bytes_hex: String::new(),
                tokens: Vec::new(),
                flow: None,
                plain_text: "main:".into(),
                comment: None,
                overlaps_label: false,
                target_va: None,
            },
            DisasmRowData {
                row_kind: "insn",
                va: 0x401000,
                byte_len: 1,
                bytes_hex: "55".into(),
                tokens: Vec::new(),
                flow: None,
                plain_text: "push rbp".into(),
                comment: None,
                overlaps_label: false,
                target_va: None,
            },
            DisasmRowData {
                row_kind: "insn",
                va: 0x401001,
                byte_len: 3,
                bytes_hex: "48 89 e5".into(),
                tokens: Vec::new(),
                flow: None,
                plain_text: "mov rbp, rsp".into(),
                comment: None,
                overlaps_label: false,
                target_va: None,
            },
        ];
        assert_eq!(step_disasm_va(&rows, 0x401000, 1), Some(0x401001));
        assert_eq!(step_disasm_va(&rows, 0x401001, -1), Some(0x401000));
        assert_eq!(step_disasm_va(&rows, 0x401000, -1), None);
        assert_eq!(count_disasm_matches(&rows, "rbp"), 2);
        assert_eq!(find_disasm_row(&rows, "rbp", 0, false), 1);
        assert_eq!(find_disasm_row(&rows, "rbp", 2, false), 2);
        assert_eq!(find_disasm_row(&rows, "48 89", 0, false), 2);
        assert_eq!(find_disasm_row(&rows, "push", 2, true), 1);
    }
}
