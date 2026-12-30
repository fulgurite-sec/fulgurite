// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Virtualized `XrefsListModel` (`QAbstractListModel` in pure Rust via `cxx-qt 0.10`)
//! exposing incoming (`IN`) and outgoing (`OUT`) cross-references with certainty
//! and provenance details.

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
        #[qproperty(i32, in_count)]
        #[qproperty(i32, out_count)]
        #[qproperty(QString, active_tab)]
        type XrefsListModel = super::XrefsListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut XrefsListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut XrefsListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &XrefsListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &XrefsListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &XrefsListModel) -> QHash_i32_QByteArray;

        /// Reloads `IN` and `OUT` xrefs from the shared `AppHub`.
        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut XrefsListModel>);

        /// Switches active tab between `"in"` and `"out"`.
        #[qinvokable]
        fn set_tab(self: Pin<&mut XrefsListModel>, tab: QString);
    }
}

use crate::hub::{XrefRowData, hub};
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use std::pin::Pin;

const USER_ROLE: i32 = 256;

fn qvar_str(s: &str) -> QVariant {
    QVariant::from(&QString::from(s))
}

fn qvar_bool(b: bool) -> QVariant {
    QVariant::from(&b)
}

pub struct XrefsListModelRust {
    row_total: i32,
    in_count: i32,
    out_count: i32,
    active_tab: QString,
    in_rows: Vec<XrefRowData>,
    out_rows: Vec<XrefRowData>,
}

impl Default for XrefsListModelRust {
    fn default() -> Self {
        Self {
            row_total: 0,
            in_count: 0,
            out_count: 0,
            active_tab: QString::from("in"),
            in_rows: Vec::new(),
            out_rows: Vec::new(),
        }
    }
}

impl XrefsListModelRust {
    fn active_slice(&self) -> &[XrefRowData] {
        if self.active_tab.to_string() == "out" {
            &self.out_rows
        } else {
            &self.in_rows
        }
    }
}

impl qobject::XrefsListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().active_slice().len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("direction"));
        roles.insert(USER_ROLE + 1, QByteArray::from("vaHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("site"));
        roles.insert(USER_ROLE + 3, QByteArray::from("kindLabel"));
        roles.insert(USER_ROLE + 4, QByteArray::from("kindTier"));
        roles.insert(USER_ROLE + 5, QByteArray::from("via"));
        roles.insert(USER_ROLE + 6, QByteArray::from("certain"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(item) = self.rust().active_slice().get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(item.direction),
            x if x == USER_ROLE + 1 => qvar_str(&item.jump_va_hex),
            x if x == USER_ROLE + 2 => qvar_str(&item.site),
            x if x == USER_ROLE + 3 => qvar_str(&item.kind_label),
            x if x == USER_ROLE + 4 => qvar_str(item.kind_tier),
            x if x == USER_ROLE + 5 => qvar_str(&item.via),
            x if x == USER_ROLE + 6 => qvar_bool(item.certain),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let in_rows = hub().xrefs_in.lock().map(|g| g.clone()).unwrap_or_default();
        let out_rows = hub()
            .xrefs_out
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let in_len = in_rows.len() as i32;
        let out_len = out_rows.len() as i32;

        self.as_mut().begin_reset_model();
        {
            let mut r = self.as_mut().rust_mut();
            r.in_rows = in_rows;
            r.out_rows = out_rows;
        }
        self.as_mut().end_reset_model();

        let total = self.rust().active_slice().len() as i32;
        self.as_mut().set_in_count(in_len);
        self.as_mut().set_out_count(out_len);
        self.as_mut().set_row_total(total);
    }

    pub fn set_tab(mut self: Pin<&mut Self>, tab: QString) {
        let next = if tab.to_string() == "out" {
            "out"
        } else {
            "in"
        };
        if self.active_tab().to_string() == next {
            return;
        }
        self.as_mut().begin_reset_model();
        self.as_mut().set_active_tab(QString::from(next));
        self.as_mut().end_reset_model();
        let total = self.rust().active_slice().len() as i32;
        self.as_mut().set_row_total(total);
    }
}
