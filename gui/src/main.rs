// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Native Rust + QML desktop workbench for Fulgurite (`fulgurite`).

mod controller;
mod diagnostics;
mod facts_model;
mod file_browser;
mod graph_model;
mod hex_model;
mod highlight;
mod http;
mod hub;
mod keybinds;
mod models;
mod overview_model;
mod strings_model;
mod theme_bridge;
mod worker;
mod xrefs_model;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QQuickStyle, QString, QUrl};
use std::env;

fn main() {
    let mut smoke_test = false;
    let mut binary_path: Option<String> = None;

    for arg in env::args().skip(1) {
        if arg == "--version" || arg == "-V" {
            println!("fulgurite {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        if arg == "--smoke-test" {
            smoke_test = true;
        } else if binary_path.is_none() && !arg.starts_with('-') {
            binary_path = Some(arg);
        }
    }

    let app_hub = hub::hub();
    if let Ok(mut guard) = app_hub.smoke_test_mode.lock() {
        *guard = smoke_test;
    }
    if let Some(path) = binary_path
        && let Ok(mut guard) = app_hub.startup_binary.lock()
    {
        *guard = Some(path);
    }

    // Use Qt's Basic style so custom 24+ dark/light themes render cleanly
    // without OS widget-theme bleed across Linux/Windows/macOS.
    QQuickStyle::set_style(&QString::from("Basic"));

    let mut app = QGuiApplication::new();
    if let Some(mut app_pin) = app.as_mut() {
        app_pin
            .as_mut()
            .set_application_name(&QString::from("fulgurite"));
        app_pin
            .as_mut()
            .set_application_display_name(&QString::from("Fulgurite"));
        app_pin
            .as_mut()
            .set_application_version(&QString::from(env!("CARGO_PKG_VERSION")));
        app_pin
            .as_mut()
            .set_organization_name(&QString::from("Fulgurite"));
        app_pin
            .as_mut()
            .set_organization_domain(&QString::from("fulgurite-sec.org"));
        QGuiApplication::set_desktop_file_name(&QString::from("fulgurite"));
    }
    let mut engine = QQmlApplicationEngine::new();

    if let Some(engine) = engine.as_mut() {
        engine.load(&QUrl::from("qrc:/qt/qml/com/fulgurite/gui/qml/Main.qml"));
    }

    if let Some(app) = app.as_mut() {
        app.exec();
    }
}
