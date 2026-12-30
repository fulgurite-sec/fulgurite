// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! `ThemeBridge` QObject exposing all 37 `fg_theme::ThemePalette` semantic color
//! tokens to QML, live theme switching, local `.vsix`/`.json` import, and
//! explicit-action Open VSX search/install.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, active_theme_id)]
        #[qproperty(QString, active_theme_name)]
        #[qproperty(QString, active_theme_author)]
        #[qproperty(bool, is_dark)]
        #[qproperty(i32, theme_count)]
        #[qproperty(bool, store_busy)]
        #[qproperty(QString, status_message)]
        // --- Chrome & Surfaces ---
        #[qproperty(QString, bg_canvas)]
        #[qproperty(QString, bg_surface)]
        #[qproperty(QString, bg_elevated)]
        #[qproperty(QString, bg_hover)]
        #[qproperty(QString, bg_selection)]
        #[qproperty(QString, bg_linked_highlight)]
        #[qproperty(QString, border_subtle)]
        #[qproperty(QString, border_strong)]
        #[qproperty(QString, text_primary)]
        #[qproperty(QString, text_secondary)]
        #[qproperty(QString, text_muted)]
        #[qproperty(QString, accent)]
        #[qproperty(QString, accent_fg)]
        // --- Disassembly & IR Syntax ---
        #[qproperty(QString, syntax_addr)]
        #[qproperty(QString, syntax_bytes)]
        #[qproperty(QString, syntax_mnem)]
        #[qproperty(QString, syntax_flow)]
        #[qproperty(QString, syntax_ret)]
        #[qproperty(QString, syntax_reg)]
        #[qproperty(QString, syntax_imm)]
        #[qproperty(QString, syntax_sym)]
        #[qproperty(QString, syntax_string)]
        #[qproperty(QString, syntax_comment)]
        #[qproperty(QString, syntax_ir_op)]
        #[qproperty(QString, syntax_ir_type)]
        #[qproperty(QString, syntax_mem)]
        // --- CFG Graph & Semantic Status ---
        #[qproperty(QString, graph_edge_true)]
        #[qproperty(QString, graph_edge_false)]
        #[qproperty(QString, graph_edge_uncond)]
        #[qproperty(QString, graph_edge_indirect)]
        #[qproperty(QString, graph_block_bg)]
        #[qproperty(QString, graph_block_header)]
        #[qproperty(QString, conf_certain)]
        #[qproperty(QString, conf_high)]
        #[qproperty(QString, conf_medium)]
        #[qproperty(QString, conf_low)]
        #[qproperty(QString, badge_info)]
        type ThemeBridge = super::ThemeBridgeRust;

        /// Emitted whenever the active palette changes so Disasm/IR models re-highlight.
        #[qsignal]
        fn palette_changed(self: Pin<&mut ThemeBridge>);

        /// Emitted whenever installed themes list changes.
        #[qsignal]
        fn themes_changed(self: Pin<&mut ThemeBridge>);

        /// Emitted whenever Open VSX search results update.
        #[qsignal]
        fn store_results_changed(self: Pin<&mut ThemeBridge>);

        /// Activates an installed theme by slug ID and persists the choice.
        #[qinvokable]
        fn select_theme(self: Pin<&mut ThemeBridge>, id: QString);

        /// Imports a local `.vsix` or `.json`/`.jsonc` VS Code theme file (accepts `file://` URLs).
        #[qinvokable]
        fn import_local_file(self: Pin<&mut ThemeBridge>, path_or_url: QString);

        /// Removes a user-installed theme by slug ID (built-ins cannot be removed).
        #[qinvokable]
        fn remove_theme(self: Pin<&mut ThemeBridge>, id: QString);

        /// Searches the Open VSX Themes registry (network call only on explicit user click).
        #[qinvokable]
        fn search_store(self: Pin<&mut ThemeBridge>, query: QString);

        /// Downloads and installs the Open VSX theme at `index` in the search results.
        #[qinvokable]
        fn install_store_entry(self: Pin<&mut ThemeBridge>, index: i32);
    }

    impl cxx_qt::Threading for ThemeBridge {}
    impl cxx_qt::Initialize for ThemeBridge {}
}

use crate::diagnostics::GuiConfig;
use crate::hub::hub;
use crate::worker::{NetCmd, NetEvent, NetWorker};
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use fg_theme::store::{default_themes_dir, remove_user_theme, save_theme};
use fg_theme::vscode::{import_vscode_json, import_vsix_bytes};
use fg_theme::{Theme, ThemeError, ThemeKind, ThemeRegistry, default_theme};
use std::path::PathBuf;
use std::pin::Pin;

pub struct ThemeBridgeRust {
    active_theme_id: QString,
    active_theme_name: QString,
    active_theme_author: QString,
    is_dark: bool,
    theme_count: i32,
    store_busy: bool,
    status_message: QString,

    bg_canvas: QString,
    bg_surface: QString,
    bg_elevated: QString,
    bg_hover: QString,
    bg_selection: QString,
    bg_linked_highlight: QString,
    border_subtle: QString,
    border_strong: QString,
    text_primary: QString,
    text_secondary: QString,
    text_muted: QString,
    accent: QString,
    accent_fg: QString,

    syntax_addr: QString,
    syntax_bytes: QString,
    syntax_mnem: QString,
    syntax_flow: QString,
    syntax_ret: QString,
    syntax_reg: QString,
    syntax_imm: QString,
    syntax_sym: QString,
    syntax_string: QString,
    syntax_comment: QString,
    syntax_ir_op: QString,
    syntax_ir_type: QString,
    syntax_mem: QString,

    graph_edge_true: QString,
    graph_edge_false: QString,
    graph_edge_uncond: QString,
    graph_edge_indirect: QString,
    graph_block_bg: QString,
    graph_block_header: QString,
    conf_certain: QString,
    conf_high: QString,
    conf_medium: QString,
    conf_low: QString,
    badge_info: QString,

    registry: ThemeRegistry,
    net: Option<NetWorker>,
}

impl Default for ThemeBridgeRust {
    fn default() -> Self {
        let dir = default_themes_dir();
        let registry = ThemeRegistry::load_dir(&dir).unwrap_or_default();
        let desired_id = hub()
            .active_theme_id
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "fulgurite-obsidian".into());
        let theme = registry
            .get(&desired_id)
            .cloned()
            .unwrap_or_else(default_theme);
        let count = registry.list().len() as i32;
        let p = &theme.palette;

        Self {
            active_theme_id: QString::from(theme.id.as_str()),
            active_theme_name: QString::from(theme.name.as_str()),
            active_theme_author: QString::from(theme.author.as_str()),
            is_dark: theme.kind == ThemeKind::Dark,
            theme_count: count,
            store_busy: false,
            status_message: QString::from(""),

            bg_canvas: QString::from(p.bg_canvas.to_qt_hex().as_str()),
            bg_surface: QString::from(p.bg_surface.to_qt_hex().as_str()),
            bg_elevated: QString::from(p.bg_elevated.to_qt_hex().as_str()),
            bg_hover: QString::from(p.bg_hover.to_qt_hex().as_str()),
            bg_selection: QString::from(p.bg_selection.to_qt_hex().as_str()),
            bg_linked_highlight: QString::from(p.bg_linked_highlight.to_qt_hex().as_str()),
            border_subtle: QString::from(p.border_subtle.to_qt_hex().as_str()),
            border_strong: QString::from(p.border_strong.to_qt_hex().as_str()),
            text_primary: QString::from(p.text_primary.to_qt_hex().as_str()),
            text_secondary: QString::from(p.text_secondary.to_qt_hex().as_str()),
            text_muted: QString::from(p.text_muted.to_qt_hex().as_str()),
            accent: QString::from(p.accent.to_qt_hex().as_str()),
            accent_fg: QString::from(p.accent_fg.to_qt_hex().as_str()),

            syntax_addr: QString::from(p.syntax_addr.to_qt_hex().as_str()),
            syntax_bytes: QString::from(p.syntax_bytes.to_qt_hex().as_str()),
            syntax_mnem: QString::from(p.syntax_mnem.to_qt_hex().as_str()),
            syntax_flow: QString::from(p.syntax_flow.to_qt_hex().as_str()),
            syntax_ret: QString::from(p.syntax_ret.to_qt_hex().as_str()),
            syntax_reg: QString::from(p.syntax_reg.to_qt_hex().as_str()),
            syntax_imm: QString::from(p.syntax_imm.to_qt_hex().as_str()),
            syntax_sym: QString::from(p.syntax_sym.to_qt_hex().as_str()),
            syntax_string: QString::from(p.syntax_string.to_qt_hex().as_str()),
            syntax_comment: QString::from(p.syntax_comment.to_qt_hex().as_str()),
            syntax_ir_op: QString::from(p.syntax_ir_op.to_qt_hex().as_str()),
            syntax_ir_type: QString::from(p.syntax_ir_type.to_qt_hex().as_str()),
            syntax_mem: QString::from(p.syntax_mem.to_qt_hex().as_str()),

            graph_edge_true: QString::from(p.graph_edge_true.to_qt_hex().as_str()),
            graph_edge_false: QString::from(p.graph_edge_false.to_qt_hex().as_str()),
            graph_edge_uncond: QString::from(p.graph_edge_uncond.to_qt_hex().as_str()),
            graph_edge_indirect: QString::from(p.graph_edge_indirect.to_qt_hex().as_str()),
            graph_block_bg: QString::from(p.graph_block_bg.to_qt_hex().as_str()),
            graph_block_header: QString::from(p.graph_block_header.to_qt_hex().as_str()),
            conf_certain: QString::from(p.conf_certain.to_qt_hex().as_str()),
            conf_high: QString::from(p.conf_high.to_qt_hex().as_str()),
            conf_medium: QString::from(p.conf_medium.to_qt_hex().as_str()),
            conf_low: QString::from(p.conf_low.to_qt_hex().as_str()),
            badge_info: QString::from(p.badge_info.to_qt_hex().as_str()),

            registry,
            net: None,
        }
    }
}

impl cxx_qt::Initialize for qobject::ThemeBridge {
    fn initialize(mut self: Pin<&mut Self>) {
        let qt_thread = self.qt_thread();
        let net = NetWorker::spawn(move |event| {
            let _ = qt_thread.queue(move |mut obj| match event {
                NetEvent::StoreSearchDone(Ok(entries)) => {
                    let count = entries.len();
                    if let Ok(mut guard) = hub().store_entries.lock() {
                        *guard = entries;
                    }
                    obj.as_mut().set_store_busy(false);
                    obj.as_mut().set_status_message(QString::from(
                        format!("Found {count} themes on Open VSX").as_str(),
                    ));
                    obj.as_mut().store_results_changed();
                }
                NetEvent::StoreSearchDone(Err(err)) => {
                    obj.as_mut().set_store_busy(false);
                    obj.as_mut().set_status_message(QString::from(
                        format!("Store search failed: {err}").as_str(),
                    ));
                }
                NetEvent::StoreInstallDone(Ok(themes)) => {
                    let installed = themes.len();
                    let first_id = themes.first().map(|t| t.id.clone());
                    for theme in themes {
                        let _ = obj.as_mut().rust_mut().registry.install_theme(theme);
                    }
                    obj.as_mut().sync_registry_to_hub();
                    obj.as_mut().set_store_busy(false);
                    if let Some(id) = first_id {
                        obj.as_mut().apply_theme_by_id(&id);
                    }
                    obj.as_mut().set_status_message(QString::from(
                        format!("Installed {installed} theme(s) from Open VSX").as_str(),
                    ));
                    obj.as_mut().themes_changed();
                    obj.as_mut().store_results_changed();
                }
                NetEvent::StoreInstallDone(Err(err)) => {
                    obj.as_mut().set_store_busy(false);
                    obj.as_mut().set_status_message(QString::from(
                        format!("Install failed: {err}").as_str(),
                    ));
                }
                NetEvent::DiagnosticsSent(_) => {}
            });
        });
        self.as_mut().rust_mut().net = Some(net);
    }
}

impl qobject::ThemeBridge {
    fn sync_registry_to_hub(mut self: Pin<&mut Self>) {
        let themes: Vec<Theme> = self.rust().registry.list().into_iter().cloned().collect();
        let count = themes.len() as i32;
        if let Ok(mut guard) = hub().themes.lock() {
            *guard = themes;
        }
        self.as_mut().set_theme_count(count);
    }

    fn apply_theme_by_id(mut self: Pin<&mut Self>, id: &str) {
        let Some(theme) = self.rust().registry.get(id).cloned() else {
            return;
        };
        let p = &theme.palette;

        self.as_mut()
            .set_active_theme_id(QString::from(theme.id.as_str()));
        self.as_mut()
            .set_active_theme_name(QString::from(theme.name.as_str()));
        self.as_mut()
            .set_active_theme_author(QString::from(theme.author.as_str()));
        self.as_mut().set_is_dark(theme.kind == ThemeKind::Dark);

        self.as_mut()
            .set_bg_canvas(QString::from(p.bg_canvas.to_qt_hex().as_str()));
        self.as_mut()
            .set_bg_surface(QString::from(p.bg_surface.to_qt_hex().as_str()));
        self.as_mut()
            .set_bg_elevated(QString::from(p.bg_elevated.to_qt_hex().as_str()));
        self.as_mut()
            .set_bg_hover(QString::from(p.bg_hover.to_qt_hex().as_str()));
        self.as_mut()
            .set_bg_selection(QString::from(p.bg_selection.to_qt_hex().as_str()));
        self.as_mut()
            .set_bg_linked_highlight(QString::from(p.bg_linked_highlight.to_qt_hex().as_str()));
        self.as_mut()
            .set_border_subtle(QString::from(p.border_subtle.to_qt_hex().as_str()));
        self.as_mut()
            .set_border_strong(QString::from(p.border_strong.to_qt_hex().as_str()));
        self.as_mut()
            .set_text_primary(QString::from(p.text_primary.to_qt_hex().as_str()));
        self.as_mut()
            .set_text_secondary(QString::from(p.text_secondary.to_qt_hex().as_str()));
        self.as_mut()
            .set_text_muted(QString::from(p.text_muted.to_qt_hex().as_str()));
        self.as_mut()
            .set_accent(QString::from(p.accent.to_qt_hex().as_str()));
        self.as_mut()
            .set_accent_fg(QString::from(p.accent_fg.to_qt_hex().as_str()));

        self.as_mut()
            .set_syntax_addr(QString::from(p.syntax_addr.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_bytes(QString::from(p.syntax_bytes.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_mnem(QString::from(p.syntax_mnem.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_flow(QString::from(p.syntax_flow.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_ret(QString::from(p.syntax_ret.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_reg(QString::from(p.syntax_reg.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_imm(QString::from(p.syntax_imm.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_sym(QString::from(p.syntax_sym.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_string(QString::from(p.syntax_string.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_comment(QString::from(p.syntax_comment.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_ir_op(QString::from(p.syntax_ir_op.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_ir_type(QString::from(p.syntax_ir_type.to_qt_hex().as_str()));
        self.as_mut()
            .set_syntax_mem(QString::from(p.syntax_mem.to_qt_hex().as_str()));

        self.as_mut()
            .set_graph_edge_true(QString::from(p.graph_edge_true.to_qt_hex().as_str()));
        self.as_mut()
            .set_graph_edge_false(QString::from(p.graph_edge_false.to_qt_hex().as_str()));
        self.as_mut()
            .set_graph_edge_uncond(QString::from(p.graph_edge_uncond.to_qt_hex().as_str()));
        self.as_mut()
            .set_graph_edge_indirect(QString::from(p.graph_edge_indirect.to_qt_hex().as_str()));
        self.as_mut()
            .set_graph_block_bg(QString::from(p.graph_block_bg.to_qt_hex().as_str()));
        self.as_mut()
            .set_graph_block_header(QString::from(p.graph_block_header.to_qt_hex().as_str()));
        self.as_mut()
            .set_conf_certain(QString::from(p.conf_certain.to_qt_hex().as_str()));
        self.as_mut()
            .set_conf_high(QString::from(p.conf_high.to_qt_hex().as_str()));
        self.as_mut()
            .set_conf_medium(QString::from(p.conf_medium.to_qt_hex().as_str()));
        self.as_mut()
            .set_conf_low(QString::from(p.conf_low.to_qt_hex().as_str()));
        self.as_mut()
            .set_badge_info(QString::from(p.badge_info.to_qt_hex().as_str()));

        if let Ok(mut guard) = hub().palette.lock() {
            *guard = theme.palette.clone();
        }
        if let Ok(mut guard) = hub().active_theme_id.lock() {
            *guard = theme.id.clone();
        }
        if let Ok(mut cfg) = hub().config.lock() {
            cfg.active_theme_id = theme.id.clone();
            let _ = cfg.save(&GuiConfig::default_path());
        }

        self.as_mut().palette_changed();
        self.as_mut().themes_changed();
    }

    pub fn select_theme(mut self: Pin<&mut Self>, id: QString) {
        let slug = id.to_string();
        self.as_mut().apply_theme_by_id(&slug);
    }

    pub fn import_local_file(mut self: Pin<&mut Self>, path_or_url: QString) {
        let raw = path_or_url.to_string();
        let path_str = strip_file_url(&raw);
        let path = PathBuf::from(&path_str);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                self.as_mut().set_status_message(QString::from(
                    format!("Failed to read file: {e}").as_str(),
                ));
                return;
            }
        };

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let themes = if ext == "vsix" || ext == "zip" {
            import_vsix_bytes(&bytes)
        } else {
            let fallback_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Imported Theme");
            std::str::from_utf8(&bytes)
                .map_err(|e| ThemeError::InvalidJsonc(format!("invalid UTF-8: {e}")))
                .and_then(|text| import_vscode_json(text, fallback_name))
                .map(|t| vec![t])
        };

        match themes {
            Ok(list) => {
                let dir = default_themes_dir();
                let count = list.len();
                let first_id = list.first().map(|t| t.id.clone());
                for theme in list {
                    if let Err(e) = save_theme(&dir, &theme) {
                        self.as_mut().set_status_message(QString::from(
                            format!("Save failed: {e}").as_str(),
                        ));
                        return;
                    }
                    let _ = self.as_mut().rust_mut().registry.install_theme(theme);
                }
                self.as_mut().sync_registry_to_hub();
                if let Some(id) = first_id {
                    self.as_mut().apply_theme_by_id(&id);
                }
                self.as_mut().set_status_message(QString::from(
                    format!("Imported {count} theme(s) from {}", path.display()).as_str(),
                ));
            }
            Err(e) => {
                self.as_mut()
                    .set_status_message(QString::from(format!("Import failed: {e}").as_str()));
            }
        }
    }

    pub fn remove_theme(mut self: Pin<&mut Self>, id: QString) {
        let slug = id.to_string();
        if !self.as_mut().rust_mut().registry.remove_user_theme(&slug) {
            return;
        }
        let _ = remove_user_theme(&default_themes_dir(), &slug);
        self.as_mut().sync_registry_to_hub();
        if self.active_theme_id().to_string() == slug {
            self.as_mut().apply_theme_by_id("fulgurite-obsidian");
        } else {
            self.as_mut().themes_changed();
        }
        self.as_mut()
            .set_status_message(QString::from(format!("Removed theme '{slug}'").as_str()));
    }

    pub fn search_store(mut self: Pin<&mut Self>, query: QString) {
        self.as_mut().set_store_busy(true);
        self.as_mut()
            .set_status_message(QString::from("Searching Open VSX..."));
        if let Some(ref net) = self.rust().net {
            net.send(NetCmd::SearchOpenVsx {
                query: query.to_string(),
            });
        }
    }

    pub fn install_store_entry(mut self: Pin<&mut Self>, index: i32) {
        let entry = hub()
            .store_entries
            .lock()
            .ok()
            .and_then(|g| usize::try_from(index).ok().and_then(|i| g.get(i).cloned()));
        let Some(entry) = entry else {
            return;
        };
        self.as_mut().set_store_busy(true);
        self.as_mut().set_status_message(QString::from(
            format!("Downloading {}...", entry.display_name).as_str(),
        ));
        if let Some(ref net) = self.rust().net {
            net.send(NetCmd::InstallOpenVsx { entry });
        }
    }
}

/// Converts a Qt `file:///...` URL or plain path into a local filesystem path.
pub fn strip_file_url(input: &str) -> String {
    let trimmed = input.trim();
    let Some(rest) = trimmed.strip_prefix("file://") else {
        return trimmed.to_string();
    };
    let decoded = percent_decode(rest);
    // Qt FileDialog on Windows emits `file:///C:/Users/...`, which leaves a
    // leading `/` before the drive letter after stripping `file://`.
    let bytes = decoded.as_bytes();
    if bytes.len() >= 4
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
        && (bytes[3] == b'/' || bytes[3] == b'\\')
    {
        decoded[1..].to_string()
    } else {
        decoded
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::strip_file_url;

    #[test]
    fn strip_file_url_handles_unix_and_windows_paths() {
        assert_eq!(strip_file_url("/bin/true"), "/bin/true");
        assert_eq!(
            strip_file_url("file:///home/user/my%20dir/app"),
            "/home/user/my dir/app"
        );
        assert_eq!(
            strip_file_url("file:///C:/Users/user/my%20dir/app.exe"),
            "C:/Users/user/my dir/app.exe"
        );
    }
}
