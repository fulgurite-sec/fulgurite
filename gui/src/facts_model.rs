// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `QAbstractListModel`s for the Facts & Evidence inspector, Stack
//! Frame layout visualizer, and lightweight Console activity log.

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
        // ==================== FactsListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type FactsListModel = super::FactsListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut FactsListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut FactsListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &FactsListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &FactsListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &FactsListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut FactsListModel>);

        // ==================== StackFrameListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        #[qproperty(i32, promoted_count)]
        type StackFrameListModel = super::StackFrameListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut StackFrameListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut StackFrameListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &StackFrameListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &StackFrameListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &StackFrameListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut StackFrameListModel>);

        // ==================== ConsoleListModel ====================
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        #[qproperty(i32, row_total)]
        type ConsoleListModel = super::ConsoleListModelRust;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut ConsoleListModel>);

        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut ConsoleListModel>);

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &ConsoleListModel, parent: &QModelIndex) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &ConsoleListModel, index: &QModelIndex, role: i32) -> QVariant;

        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &ConsoleListModel) -> QHash_i32_QByteArray;

        #[qinvokable]
        fn sync_from_hub(self: Pin<&mut ConsoleListModel>);
    }
}

use crate::hub::{ConsoleRowData, FactSlotRowData, StackSlotRowData, hub};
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

fn qvar_i32(v: i32) -> QVariant {
    QVariant::from(&v)
}

// ============================================================================
// 1. FactsListModel
// ============================================================================

#[derive(Default)]
pub struct FactsListModelRust {
    row_total: i32,
    rows: Vec<FactSlotRowData>,
}

impl qobject::FactsListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("slotKind"));
        roles.insert(USER_ROLE + 1, QByteArray::from("verdict"));
        roles.insert(USER_ROLE + 2, QByteArray::from("claim"));
        roles.insert(USER_ROLE + 3, QByteArray::from("pass"));
        roles.insert(USER_ROLE + 4, QByteArray::from("status"));
        roles.insert(USER_ROLE + 5, QByteArray::from("confidenceText"));
        roles.insert(USER_ROLE + 6, QByteArray::from("confidenceTier"));
        roles.insert(USER_ROLE + 7, QByteArray::from("evidenceLines"));
        roles.insert(USER_ROLE + 8, QByteArray::from("competingCount"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(item) = self.rust().rows.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(&item.slot_kind),
            x if x == USER_ROLE + 1 => qvar_str(&item.verdict),
            x if x == USER_ROLE + 2 => qvar_str(&item.claim),
            x if x == USER_ROLE + 3 => qvar_str(&item.pass),
            x if x == USER_ROLE + 4 => qvar_str(&item.status),
            x if x == USER_ROLE + 5 => qvar_str(&item.confidence_text),
            x if x == USER_ROLE + 6 => qvar_str(item.confidence_tier),
            x if x == USER_ROLE + 7 => qvar_str(&item.evidence_lines),
            x if x == USER_ROLE + 8 => qvar_i32(item.competing_count),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub()
            .fact_slots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = snapshot;
        self.as_mut().end_reset_model();
        let total = self.rust().rows.len() as i32;
        self.as_mut().set_row_total(total);
    }
}

// ============================================================================
// 2. StackFrameListModel
// ============================================================================

#[derive(Default)]
pub struct StackFrameListModelRust {
    row_total: i32,
    promoted_count: i32,
    rows: Vec<StackSlotRowData>,
}

impl qobject::StackFrameListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("label"));
        roles.insert(USER_ROLE + 1, QByteArray::from("offsetHex"));
        roles.insert(USER_ROLE + 2, QByteArray::from("sizeText"));
        roles.insert(USER_ROLE + 3, QByteArray::from("role"));
        roles.insert(USER_ROLE + 4, QByteArray::from("promotedTo"));
        roles.insert(USER_ROLE + 5, QByteArray::from("isPromoted"));
        roles.insert(USER_ROLE + 6, QByteArray::from("escaped"));
        roles.insert(USER_ROLE + 7, QByteArray::from("overlapping"));
        roles.insert(USER_ROLE + 8, QByteArray::from("accessSummary"));
        roles.insert(USER_ROLE + 9, QByteArray::from("firstVaHex"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(item) = self.rust().rows.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(&item.label),
            x if x == USER_ROLE + 1 => qvar_str(&item.offset_hex),
            x if x == USER_ROLE + 2 => qvar_str(&item.size_text),
            x if x == USER_ROLE + 3 => qvar_str(&item.role),
            x if x == USER_ROLE + 4 => qvar_str(&item.promoted_to),
            x if x == USER_ROLE + 5 => qvar_bool(item.is_promoted),
            x if x == USER_ROLE + 6 => qvar_bool(item.escaped),
            x if x == USER_ROLE + 7 => qvar_bool(item.overlapping),
            x if x == USER_ROLE + 8 => qvar_str(&item.access_summary),
            x if x == USER_ROLE + 9 => qvar_str(&item.first_va_hex),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub()
            .stack_slots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let promoted = snapshot.iter().filter(|s| s.is_promoted).count() as i32;
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = snapshot;
        self.as_mut().end_reset_model();
        let total = self.rust().rows.len() as i32;
        self.as_mut().set_row_total(total);
        self.as_mut().set_promoted_count(promoted);
    }
}

// ============================================================================
// 3. ConsoleListModel
// ============================================================================

#[derive(Default)]
pub struct ConsoleListModelRust {
    row_total: i32,
    rows: Vec<ConsoleRowData>,
}

impl qobject::ConsoleListModel {
    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rust().rows.len() as i32
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(USER_ROLE, QByteArray::from("timestamp"));
        roles.insert(USER_ROLE + 1, QByteArray::from("level"));
        roles.insert(USER_ROLE + 2, QByteArray::from("message"));
        roles
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Ok(row) = usize::try_from(index.row()) else {
            return QVariant::default();
        };
        let Some(item) = self.rust().rows.get(row) else {
            return QVariant::default();
        };
        match role {
            x if x == USER_ROLE => qvar_str(&item.timestamp),
            x if x == USER_ROLE + 1 => qvar_str(item.level),
            x if x == USER_ROLE + 2 => qvar_str(&item.message),
            _ => QVariant::default(),
        }
    }

    pub fn sync_from_hub(mut self: Pin<&mut Self>) {
        let snapshot = hub()
            .console_rows
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = snapshot;
        self.as_mut().end_reset_model();
        let total = self.rust().rows.len() as i32;
        self.as_mut().set_row_total(total);
    }
}
