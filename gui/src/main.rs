// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Native Rust + QML desktop workbench for Fulgurite (`fulgurite`).

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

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
use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::Ordering;

#[cfg(target_os = "windows")]
fn attach_parent_console_if_needed() {
    use std::ffi::c_void;

    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn AttachConsole(dw_process_id: u32) -> i32;
    }

    // Only attach when stdout or stderr is unattached (interactive cmd/pwsh).
    // When redirected to a pipe or file, Windows already provides valid handles.
    // SAFETY: Standard Win32 kernel32 handle query and console attachment.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        let err = GetStdHandle(STD_ERROR_HANDLE);
        let missing = |h: *mut c_void| h.is_null() || h == INVALID_HANDLE_VALUE;
        if missing(out) || missing(err) {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn print_help() {
    println!(
        "Fulgurite {} — Evidence-backed native binary analysis workbench\n\
         \n\
         Usage: fulgurite [OPTIONS] [BINARY]\n\
         \n\
         Arguments:\n\
           [BINARY]      Optional ELF or PE binary to open on startup\n\
         \n\
         Options:\n\
           -h, --help    Print help information and exit\n\
           -V, --version Print version information and exit\n\
           --smoke-test  Run headless startup/analysis check and exit",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cli_mode = args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--version" | "-V" | "--help" | "-h" | "--smoke-test"
        )
    });
    if cli_mode {
        #[cfg(target_os = "windows")]
        attach_parent_console_if_needed();
    }

    let mut smoke_test = false;
    let mut binary_path: Option<String> = None;

    for arg in &args {
        if arg == "--version" || arg == "-V" {
            println!("fulgurite {}", env!("CARGO_PKG_VERSION"));
            let _ = std::io::stdout().flush();
            return ExitCode::SUCCESS;
        }
        if arg == "--help" || arg == "-h" {
            print_help();
            let _ = std::io::stdout().flush();
            return ExitCode::SUCCESS;
        }
        if arg == "--smoke-test" {
            smoke_test = true;
        } else if binary_path.is_none() && !arg.starts_with('-') {
            binary_path = Some(arg.clone());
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

    if smoke_test && app_hub.smoke_test_failed.load(Ordering::Relaxed) {
        let _ = std::io::stderr().flush();
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
