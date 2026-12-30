// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

use cxx_qt_build::{CxxQtBuilder, QmlFile, QmlModule};
use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-changed=../docs/assets/logo-512.png");
    println!("cargo::rerun-if-env-changed=FULGURITE_WIN_ICON");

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
                "qml/FileBrowserDialog.qml",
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
    .qrc("resources.qrc")
    .qt_module("Quick")
    .qt_module("QuickControls2")
    .files([
        "src/theme_bridge.rs",
        "src/models.rs",
        "src/hex_model.rs",
        "src/xrefs_model.rs",
        "src/facts_model.rs",
        "src/file_browser.rs",
        "src/graph_model.rs",
        "src/overview_model.rs",
        "src/strings_model.rs",
        "src/controller.rs",
    ])
    .build();

    embed_windows_icon();
}

fn embed_windows_icon() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let Ok(ico_raw) = std::env::var("FULGURITE_WIN_ICON") else {
        return;
    };
    let ico = PathBuf::from(&ico_raw);
    if !ico.exists() {
        return;
    }
    println!("cargo::rerun-if-changed={}", ico.display());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("fulgurite.rc");
    let res_path = out_dir.join("fulgurite.res");
    let escaped = ico.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(&rc_path, format!("1 ICON \"{escaped}\"\n")).expect("write fulgurite.rc");
    let status = std::process::Command::new("rc.exe")
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("run rc.exe to embed Windows application icon");
    assert!(status.success(), "rc.exe failed with status {status}");
    println!("cargo::rustc-link-arg={}", res_path.display());
}
