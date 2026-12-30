// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Virtualized `HexListModel` (`QAbstractListModel` in pure Rust via `cxx-qt 0.10`)
//! rendering 16-byte rows with theme-reactive RichText byte/ASCII highlighting
//! synced to the selected instruction or MIR op.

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
        #[qproperty(i32, row_total)]
        #[qproperty(QString, window_start_hex)]
        #[qproperty(QString, synced_range_label)]
        type HexListModel = super::HexListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut HexListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut HexListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &HexListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &HexListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &HexListModel) -> QHash_i32_QByteArray;

        /// Reloads hex rows and selection range from the shared `AppHub`.
        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut HexListModel>) -> i32;

        /// Re-renders RichText cells after a live theme switch.
        #[qinvokable]
        fn rehighlight(self: Pin<&mut HexListModel>);

        /// Returns the virtual address (`"0x..."`) for byte column `col` (`0..16`) in `row`.
        #[qinvokable]
        fn byte_va_at(self: &HexListModel, row: i32, col: i32) -> QString;

        /// Returns space-separated hex bytes for `row` (e.g. `"55 48 89 e5 ..."`).
        #[qinvokable]
        fn row_bytes_text(self: &HexListModel, row: i32) -> QString;
    }
}

use crate::highlight::{render_hex_ascii_html, render_hex_bytes_html};
use crate::hub::{HexRowData, HexSelection, hub};
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use fg_theme::ThemePalette;
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

pub struct HexListModelRust {
    row_total: i32,
    window_start_hex: QString,
    synced_range_label: QString,
    rows: Vec<HexRowData>,
    bytes_html: Vec<String>,
    ascii_html: Vec<String>,
    selection: HexSelection,
}

impl Default for HexListModelRust {
    fn default() -> Self {
        Self {
            row_total: 0,
            window_start_hex: QString::from(""),
            synced_range_label: QString::from(""),
            rows: Vec::new(),
            bytes_html: Vec::new(),
            ascii_html: Vec::new(),
            selection: HexSelection::default(),
        }
    }
}

impl HexListModelRust {
    fn render_all(&mut self, palette: &ThemePalette) {
        let sel_start = self.selection.start;
        let sel_end = self.selection.end();
        self.bytes_html = self
            .rows
            .iter()
            .map(|r| render_hex_bytes_html(&r.bytes, &r.states, r.va, sel_start, sel_end, palette))
            .collect();
        self.ascii_html = self
            .rows
            .iter()
            .map(|r| render_hex_ascii_html(&r.bytes, &r.states, r.va, sel_start, sel_end, palette))
            .collect();
    }

    fn first_highlighted_row(&self) -> i32 {
        let sel_start = self.selection.start;
        let sel_end = self.selection.end();
        if sel_start >= sel_end {
            return -1;
        }
        self.rows
            .iter()
            .position(|r| {
                let row_end = r.va.saturating_add(r.bytes.len() as u64);
                sel_start < row_end && sel_end > r.va
            })
            .map_or(-1, |i| i as i32)
    }
}

impl qobject::HexListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 1, QByteArray::from("fileOffHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("bytesHtml"));
        roles.insert(USER_ROLE + 3, QByteArray::from("asciiHtml"));
        roles.insert(USER_ROLE + 4, QByteArray::from("hasHighlight"));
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
        let sel_start = r.selection.start;
        let sel_end = r.selection.end();
        let row_end = item.va.saturating_add(item.bytes.len() as u64);
        let has_hl = sel_start < sel_end && sel_start < row_end && sel_end > item.va;

        match role {
            x if x == USER_ROLE => qvar_str(&item.va_hex),
            x if x == USER_ROLE + 1 => qvar_str(&item.file_off_hex),
            x if x == USER_ROLE + 2 => qvar_str(r.bytes_html.get(row).map_or("", String::as_str)),
            x if x == USER_ROLE + 3 => qvar_str(r.ascii_html.get(row).map_or("", String::as_str)),
            x if x == USER_ROLE + 4 => qvar_bool(has_hl),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) -> i32 {
        let snapshot = hub().hex_rows.lock().map(|g| g.clone()).unwrap_or_default();
        let start = hub().hex_window_start.lock().map(|g| *g).unwrap_or(0);
        let sel = hub().hex_selection.lock().map(|g| *g).unwrap_or_default();
        let palette = hub()
            .palette
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fg_theme::default_theme().palette);

        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.rows = snapshot;
            r.selection = sel;
            r.render_all(&palette);
        }
        self.as_mut().end_reset_model();

        let total = self.rust().rows.len() as i32;
        let start_hex = if total > 0 {
            format!("0x{start:x}")
        } else {
            String::new()
        };
        let range_label = if sel.start != 0 && sel.len > 0 {
            format!(
                "Synced: 0x{:x}..0x{:x} ({} B)",
                sel.start,
                sel.end(),
                sel.len
            )
        } else {
            String::new()
        };
        let hl_row = self.rust().first_highlighted_row();

        self.as_mut().set_row_total(total);
        self.as_mut()
            .set_window_start_hex(QString::from(start_hex.as_str()));
        self.as_mut()
            .set_synced_range_label(QString::from(range_label.as_str()));
        hl_row
    }

    pub fn rehighlight(mut self: Pin<&mut Self>) {
        let palette = hub()
            .palette
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fg_theme::default_theme().palette);
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().render_all(&palette);
        self.as_mut().end_reset_model();
    }

    pub fn byte_va_at(&self, row: i32, col: i32) -> QString {
        let Ok(row_idx) = usize::try_from(row) else {
            return QString::from("");
        };
        let Some(item) = self.rust().rows.get(row_idx) else {
            return QString::from("");
        };
        let clamped_col = col.clamp(0, item.bytes.len().saturating_sub(1) as i32) as u64;
        QString::from(format!("0x{:x}", item.va.saturating_add(clamped_col)).as_str())
    }

    pub fn row_bytes_text(&self, row: i32) -> QString {
        let Ok(row_idx) = usize::try_from(row) else {
            return QString::from("");
        };
        let Some(item) = self.rust().rows.get(row_idx) else {
            return QString::from("");
        };
        let mut out = String::with_capacity(item.bytes.len() * 3);
        for (i, &val) in item.bytes.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            if matches!(
                item.states.get(i),
                Some(fg_service::hex::HexByteState::Unmapped)
            ) {
                out.push_str("??");
            } else {
                out.push_str(&format!("{val:02x}"));
            }
        }
        QString::from(out.as_str())
    }
}
