// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Curated reverse-engineering keybinding presets (*Fulgurite*, *IDA-like*,
//! *Binja-like*, *Ghidra-like*) shared by `AppController`, QML `Shortcut`s,
//! `CommandListModel`, and `SettingsDialog`.

/// Built-in keybinding preset identifiers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeybindPreset {
    Fulgurite,
    Ida,
    Binja,
    Ghidra,
}

impl KeybindPreset {
    /// All presets in UI display order.
    #[cfg(test)]
    #[must_use]
    pub const fn all() -> &'static [KeybindPreset] {
        &[
            KeybindPreset::Fulgurite,
            KeybindPreset::Ida,
            KeybindPreset::Binja,
            KeybindPreset::Ghidra,
        ]
    }

    /// Parses a persisted preset slug, falling back to [`KeybindPreset::Fulgurite`].
    #[must_use]
    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "ida" => Self::Ida,
            "binja" => Self::Binja,
            "ghidra" => Self::Ghidra,
            _ => Self::Fulgurite,
        }
    }

    /// Stable lowercase identifier stored in `GuiConfig`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Fulgurite => "fulgurite",
            Self::Ida => "ida",
            Self::Binja => "binja",
            Self::Ghidra => "ghidra",
        }
    }

    /// Human-readable preset title.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Fulgurite => "Fulgurite",
            Self::Ida => "IDA-like",
            Self::Binja => "Binja-like",
            Self::Ghidra => "Ghidra-like",
        }
    }

    /// Short plain-English summary of the preset's conventions.
    #[cfg(test)]
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Fulgurite => {
                "Ctrl+K palette, G go-to, N rename, ; comment, X xrefs, Alt+Left/Right history"
            }
            Self::Ida => {
                "Ctrl+Shift+P palette, G go-to, N rename, ; comment, X xrefs, Esc back, Ctrl+Enter forward"
            }
            Self::Binja => {
                "Ctrl+P palette, G go-to, N rename, ; comment, X xrefs, Alt+Left/Right history"
            }
            Self::Ghidra => {
                "Ctrl+K palette, G go-to, L rename, ; comment, Ctrl+Shift+F xrefs, Alt+Left/Right history"
            }
        }
    }

    /// Returns the resolved [`KeybindMap`] for this preset.
    #[must_use]
    pub const fn map(self) -> KeybindMap {
        match self {
            Self::Fulgurite => KeybindMap {
                open_binary: "Ctrl+O",
                save_project: "Ctrl+S",
                undo: "Ctrl+Z",
                redo: "Ctrl+Shift+Z",
                settings: "Ctrl+,",
                view_workbench: "Ctrl+1",
                view_graph: "Ctrl+2",
                view_overview: "Ctrl+3",
                palette: "Ctrl+K",
                goto: "G",
                toggle_graph: "Space",
                rename: "N",
                comment: ";",
                xrefs: "X",
                nav_back: "Alt+Left",
                nav_forward: "Alt+Right",
            },
            Self::Ida => KeybindMap {
                open_binary: "Ctrl+O",
                save_project: "Ctrl+S",
                undo: "Ctrl+Z",
                redo: "Ctrl+Shift+Z",
                settings: "Ctrl+,",
                view_workbench: "Ctrl+1",
                view_graph: "Ctrl+2",
                view_overview: "Ctrl+3",
                palette: "Ctrl+Shift+P",
                goto: "G",
                toggle_graph: "Space",
                rename: "N",
                comment: ";",
                xrefs: "X",
                nav_back: "Escape",
                nav_forward: "Ctrl+Return",
            },
            Self::Binja => KeybindMap {
                open_binary: "Ctrl+O",
                save_project: "Ctrl+S",
                undo: "Ctrl+Z",
                redo: "Ctrl+Shift+Z",
                settings: "Ctrl+,",
                view_workbench: "Ctrl+1",
                view_graph: "Ctrl+2",
                view_overview: "Ctrl+3",
                palette: "Ctrl+P",
                goto: "G",
                toggle_graph: "Space",
                rename: "N",
                comment: ";",
                xrefs: "X",
                nav_back: "Alt+Left",
                nav_forward: "Alt+Right",
            },
            Self::Ghidra => KeybindMap {
                open_binary: "Ctrl+O",
                save_project: "Ctrl+S",
                undo: "Ctrl+Z",
                redo: "Ctrl+Shift+Z",
                settings: "Ctrl+,",
                view_workbench: "Ctrl+1",
                view_graph: "Ctrl+2",
                view_overview: "Ctrl+3",
                palette: "Ctrl+K",
                goto: "G",
                toggle_graph: "Space",
                rename: "L",
                comment: ";",
                xrefs: "Ctrl+Shift+F",
                nav_back: "Alt+Left",
                nav_forward: "Alt+Right",
            },
        }
    }
}

/// Complete Qt key-sequence table for one preset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeybindMap {
    pub open_binary: &'static str,
    pub save_project: &'static str,
    pub undo: &'static str,
    pub redo: &'static str,
    pub settings: &'static str,
    pub view_workbench: &'static str,
    pub view_graph: &'static str,
    pub view_overview: &'static str,
    pub palette: &'static str,
    pub goto: &'static str,
    pub toggle_graph: &'static str,
    pub rename: &'static str,
    pub comment: &'static str,
    pub xrefs: &'static str,
    pub nav_back: &'static str,
    pub nav_forward: &'static str,
}

impl KeybindMap {
    /// True when `seq` is a bare key without Ctrl/Alt/Meta modifiers (e.g. `"G"`,
    /// `"Escape"`, `"Space"`), so QML must gate it on `singleKeyShortcutsEnabled`
    /// to avoid stealing input from text fields or modal dialogs.
    #[must_use]
    pub fn is_single_key(seq: &str) -> bool {
        !seq.contains("Ctrl+") && !seq.contains("Alt+") && !seq.contains("Meta+")
    }

    /// Ordered `(action, description, sequence)` rows for the Settings cheat-sheet.
    #[cfg(test)]
    #[must_use]
    pub fn shortcut_rows(&self) -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            ("Open Binary", "Load an ELF or PE file", self.open_binary),
            (
                "Command Palette",
                "Fuzzy search commands, functions, and themes",
                self.palette,
            ),
            ("Go to Address", "Jump to VA, symbol, or entry", self.goto),
            (
                "Toggle CFG Graph",
                "Switch between Linear Workbench and CFG Graph",
                self.toggle_graph,
            ),
            (
                "Workbench View",
                "Switch to Linear Workbench",
                self.view_workbench,
            ),
            (
                "CFG Graph View",
                "Switch to Interactive CFG Graph",
                self.view_graph,
            ),
            (
                "Binary Overview",
                "Switch to Overview, Checksec, Symbols & Strings",
                self.view_overview,
            ),
            ("Rename Symbol", "Assign a user name at cursor", self.rename),
            (
                "Edit Comment",
                "Attach or clear an inline comment",
                self.comment,
            ),
            (
                "Focus Xrefs",
                "Open and focus cross-references panel",
                self.xrefs,
            ),
            ("Navigate Back", "Return to previous address", self.nav_back),
            (
                "Navigate Forward",
                "Advance to next address",
                self.nav_forward,
            ),
            ("Undo Edit", "Revert the last user edit", self.undo),
            ("Redo Edit", "Re-apply the last undone edit", self.redo),
            (
                "Save Project",
                "Write SQLite cache and JSONL layer",
                self.save_project,
            ),
            (
                "Settings",
                "Open Keybind Presets & Preferences",
                self.settings,
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_presets_roundtrip_and_unknown_falls_back_to_fulgurite() {
        assert_eq!(KeybindPreset::all().len(), 4);
        for &preset in KeybindPreset::all() {
            assert_eq!(KeybindPreset::from_id(preset.id()), preset);
            assert!(!preset.display_name().is_empty());
            assert!(!preset.description().is_empty());
        }
        assert_eq!(
            KeybindPreset::from_id("unknown-preset"),
            KeybindPreset::Fulgurite
        );
        assert_eq!(KeybindPreset::from_id("IDA"), KeybindPreset::Ida);
    }

    #[test]
    fn no_preset_has_duplicate_shortcut_sequences() {
        for &preset in KeybindPreset::all() {
            let map = preset.map();
            let rows = map.shortcut_rows();
            let mut seen = BTreeSet::new();
            for (action, _desc, seq) in rows {
                assert!(
                    seen.insert(seq),
                    "preset {:?} has duplicate sequence {seq:?} for {action}",
                    preset
                );
            }
        }
    }

    #[test]
    fn single_key_detection_identifies_bare_keys_including_escape() {
        assert!(KeybindMap::is_single_key("G"));
        assert!(KeybindMap::is_single_key("Escape"));
        assert!(KeybindMap::is_single_key("Space"));
        assert!(KeybindMap::is_single_key(";"));
        assert!(!KeybindMap::is_single_key("Ctrl+K"));
        assert!(!KeybindMap::is_single_key("Alt+Left"));
        assert!(!KeybindMap::is_single_key("Ctrl+Shift+F"));
    }

    #[test]
    fn preset_specific_bindings_match_expected_conventions() {
        assert_eq!(KeybindPreset::Ida.map().nav_back, "Escape");
        assert_eq!(KeybindPreset::Ida.map().nav_forward, "Ctrl+Return");
        assert_eq!(KeybindPreset::Ida.map().palette, "Ctrl+Shift+P");
        assert_eq!(KeybindPreset::Binja.map().palette, "Ctrl+P");
        assert_eq!(KeybindPreset::Ghidra.map().rename, "L");
        assert_eq!(KeybindPreset::Ghidra.map().xrefs, "Ctrl+Shift+F");
    }
}
