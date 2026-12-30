// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

use cxx_qt_build::{CxxQtBuilder, QmlFile, QmlModule};

fn main() {
    CxxQtBuilder::new_qml_module(
        QmlModule::new("com.fulgurite.gui")
            .qml_file(QmlFile::from("qml/Theme.qml").singleton(true))
            .qml_files([
                "qml/Main.qml",
                "qml/TopBar.qml",
                "qml/ActivityRail.qml",
                "qml/FunctionsPane.qml",
                "qml/DisasmPane.qml",
                "qml/IrPane.qml",
                "qml/HexPane.qml",
                "qml/XrefsPane.qml",
                "qml/FactsInspector.qml",
                "qml/StackFrameView.qml",
                "qml/EditDialogs.qml",
                "qml/CfgGraphView.qml",
                "qml/BasicBlockCard.qml",
                "qml/GraphMinimap.qml",
                "qml/OverviewTab.qml",
                "qml/StringsPane.qml",
                "qml/SymbolsPane.qml",
                "qml/SettingsDialog.qml",
                "qml/CommandPalette.qml",
                "qml/ThemeStoreDialog.qml",
                "qml/DiagnosticsPrompt.qml",
            ]),
    )
    .qt_module("Quick")
    .qt_module("QuickControls2")
    .files([
        "src/theme_bridge.rs",
        "src/models.rs",
        "src/hex_model.rs",
        "src/xrefs_model.rs",
        "src/facts_model.rs",
        "src/graph_model.rs",
        "src/overview_model.rs",
        "src/strings_model.rs",
        "src/controller.rs",
    ])
    .build();
}
