// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! JSONC preprocessor and VS Code `.json` / `.vsix` theme importer.

use crate::builtin::builtin_theme;
use crate::contrast::{enforce_palette_contrast, is_dark};
use crate::store::sanitize_theme_id;
use crate::zip::{MAX_ENTRY_UNCOMPRESSED, MAX_TOTAL_UNCOMPRESSED, ZipArchive};
use crate::{Color, Theme, ThemeError, ThemeKind, ThemePalette, ThemeSource};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Maximum recursive `"include"` nesting depth for VS Code themes.
pub const MAX_INCLUDE_DEPTH: usize = 8;

/// Strip UTF-8 BOM, `//` line comments, `/* ... */` block comments, and
/// trailing commas from a JSONC document so standard `serde_json` can parse it.
pub fn strip_jsonc(input: &str) -> Result<String, ThemeError> {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let no_comments = strip_comments(src)?;
    Ok(strip_trailing_commas(&no_comments))
}

fn strip_comments(src: &str) -> Result<String, ThemeError> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            if !closed {
                return Err(ThemeError::InvalidJsonc(
                    "unterminated /* block comment".into(),
                ));
            }
        } else {
            out.push(b);
            i += 1;
        }
    }

    String::from_utf8(out)
        .map_err(|e| ThemeError::InvalidJsonc(format!("invalid UTF-8 after strip: {e}")))
}

fn strip_trailing_commas(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push(b);
            i += 1;
        } else if b == b',' {
            let mut look = i + 1;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < bytes.len() && (bytes[look] == b'}' || bytes[look] == b']') {
                // Skip trailing comma.
                i += 1;
            } else {
                out.push(b);
                i += 1;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }

    String::from_utf8(out).unwrap_or_default()
}

/// Import a standalone VS Code `.json` / JSONC color theme without `"include"`
/// resolution.
pub fn import_vscode_json(jsonc: &str, fallback_name: &str) -> Result<Theme, ThemeError> {
    import_vscode_json_with_includes(jsonc, fallback_name, None, |inc| {
        Err(ThemeError::InvalidTheme(format!(
            "cannot resolve theme include '{inc}' without a base directory or archive"
        )))
    })
}

/// Import a VS Code color theme with recursive `"include"` resolution.
pub fn import_vscode_json_with_includes<F>(
    jsonc: &str,
    fallback_name: &str,
    ui_theme_hint: Option<&str>,
    mut resolve_include: F,
) -> Result<Theme, ThemeError>
where
    F: FnMut(&str) -> Result<String, ThemeError>,
{
    let mut visited = BTreeSet::new();
    let merged = load_merged_theme_doc(jsonc, None, 0, &mut visited, &mut resolve_include)?;

    let display_name = merged
        .name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback_name.to_string());
    let kind = determine_kind(merged.theme_type.as_deref(), ui_theme_hint, &merged.colors);
    let palette =
        map_vscode_to_palette(kind, &merged.colors, &merged.token_rules, &merged.semantic);
    let id = sanitize_theme_id(&format!("vscode-{display_name}"))?;

    Ok(Theme {
        id,
        name: display_name,
        author: "Imported VS Code Theme".into(),
        kind,
        source: ThemeSource::VsCodeJson,
        palette,
    })
}

/// Import all themes contributed by a VS Code `.vsix` extension archive in memory.
pub fn import_vsix_bytes(bytes: &[u8]) -> Result<Vec<Theme>, ThemeError> {
    let archive = ZipArchive::parse(bytes)?;
    let mut total_budget = MAX_TOTAL_UNCOMPRESSED;

    let (pkg_dir, pkg_bytes) = read_package_json(&archive, &mut total_budget)?;
    let pkg_str = std::str::from_utf8(&pkg_bytes)
        .map_err(|_| ThemeError::InvalidTheme("package.json is not valid UTF-8".into()))?;
    let pkg_clean = strip_jsonc(pkg_str)?;
    let pkg: Value = serde_json::from_str(&pkg_clean)
        .map_err(|e| ThemeError::InvalidJsonc(format!("package.json: {e}")))?;

    let publisher = pkg
        .get("publisher")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let ext_name = pkg.get("name").and_then(Value::as_str).unwrap_or("theme");
    let version = pkg
        .get("version")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let ext_id = format!("{publisher}.{ext_name}");

    let contributes = pkg
        .get("contributes")
        .and_then(|c| c.get("themes"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ThemeError::InvalidTheme("extension package.json has no contributes.themes".into())
        })?;
    if contributes.is_empty() {
        return Err(ThemeError::InvalidTheme(
            "extension contributes.themes is empty".into(),
        ));
    }

    let mut themes = Vec::with_capacity(contributes.len());
    for entry in contributes {
        let rel_path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| ThemeError::InvalidTheme("contributed theme missing 'path'".into()))?;
        let label = entry
            .get("label")
            .and_then(Value::as_str)
            .or_else(|| entry.get("id").and_then(Value::as_str))
            .unwrap_or(ext_name);
        let ui_theme = entry.get("uiTheme").and_then(Value::as_str);

        let theme_zip_path = resolve_archive_relative(&pkg_dir, rel_path)?;
        let theme_bytes = read_budgeted(&archive, &theme_zip_path, &mut total_budget)?;
        let theme_str = std::str::from_utf8(&theme_bytes).map_err(|_| {
            ThemeError::InvalidTheme(format!("theme '{theme_zip_path}' is not valid UTF-8"))
        })?;

        let base_dir = parent_dir(&theme_zip_path).to_string();
        let mut theme = import_vscode_json_with_includes(theme_str, label, ui_theme, |inc| {
            let inc_path = resolve_archive_relative(&base_dir, inc)?;
            let inc_bytes = read_budgeted(&archive, &inc_path, &mut total_budget)?;
            String::from_utf8(inc_bytes).map_err(|_| {
                ThemeError::InvalidTheme(format!("included theme '{inc_path}' is not valid UTF-8"))
            })
        })?;

        theme.name = label.to_string();
        theme.author = publisher.to_string();
        theme.id = sanitize_theme_id(&format!("vscode-{publisher}-{ext_name}-{label}"))?;
        theme.source = ThemeSource::VsCodeVsix {
            extension_id: Some(ext_id.clone()),
            version: version.clone(),
        };
        themes.push(theme);
    }

    Ok(themes)
}

/// Read a `.vsix` file from disk and import all contributed themes.
pub fn import_vsix_file(path: &Path) -> Result<Vec<Theme>, ThemeError> {
    let bytes = fs::read(path).map_err(|source| ThemeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    import_vsix_bytes(&bytes)
}

fn read_package_json(
    archive: &ZipArchive<'_>,
    budget: &mut usize,
) -> Result<(String, Vec<u8>), ThemeError> {
    if archive
        .entries()
        .iter()
        .any(|e| e.name.eq_ignore_ascii_case("extension/package.json"))
    {
        let bytes = read_budgeted(archive, "extension/package.json", budget)?;
        return Ok(("extension".into(), bytes));
    }
    if let Some(meta) = archive
        .entries()
        .iter()
        .find(|e| e.name == "package.json" || e.name.ends_with("/package.json"))
    {
        let dir = parent_dir(&meta.name).to_string();
        let name = meta.name.clone();
        let bytes = read_budgeted(archive, &name, budget)?;
        return Ok((dir, bytes));
    }
    Err(ThemeError::InvalidTheme(
        "VSIX archive does not contain extension/package.json".into(),
    ))
}

fn read_budgeted(
    archive: &ZipArchive<'_>,
    path: &str,
    budget: &mut usize,
) -> Result<Vec<u8>, ThemeError> {
    let cap = (*budget).min(MAX_ENTRY_UNCOMPRESSED);
    let bytes = archive.read_entry_case_insensitive(path, cap)?;
    *budget = budget.saturating_sub(bytes.len());
    Ok(bytes)
}

fn parent_dir(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn resolve_archive_relative(base_dir: &str, rel: &str) -> Result<String, ThemeError> {
    let norm = rel.replace('\\', "/");
    if norm.starts_with('/') {
        return Err(ThemeError::Zip(format!(
            "absolute theme path in manifest: {rel}"
        )));
    }
    let mut stack: Vec<&str> = base_dir
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(ThemeError::Zip(format!(
                        "relative theme path escapes archive root: {rel}"
                    )));
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return Err(ThemeError::Zip(format!("empty theme path: {rel}")));
    }
    Ok(stack.join("/"))
}

// ---------------------------------------------------------------------------
// Merged VS Code theme document & TextMate scope mapping
// ---------------------------------------------------------------------------

struct TokenRule {
    scopes: Vec<String>,
    foreground: Option<Color>,
}

#[derive(Default)]
struct MergedDoc {
    name: Option<String>,
    theme_type: Option<String>,
    colors: BTreeMap<String, Color>,
    token_rules: Vec<TokenRule>,
    semantic: BTreeMap<String, Color>,
}

fn load_merged_theme_doc<F>(
    jsonc: &str,
    current_key: Option<&str>,
    depth: usize,
    visited: &mut BTreeSet<String>,
    resolve_include: &mut F,
) -> Result<MergedDoc, ThemeError>
where
    F: FnMut(&str) -> Result<String, ThemeError>,
{
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ThemeError::IncludeDepthExceeded {
            max_depth: MAX_INCLUDE_DEPTH,
        });
    }
    if let Some(key) = current_key
        && !visited.insert(key.to_string())
    {
        return Err(ThemeError::IncludeCycle(key.to_string()));
    }

    let cleaned = strip_jsonc(jsonc)?;
    let doc: Value =
        serde_json::from_str(&cleaned).map_err(|e| ThemeError::InvalidJsonc(e.to_string()))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| ThemeError::InvalidTheme("theme root must be a JSON object".into()))?;

    let mut merged = if let Some(inc) = obj.get("include").and_then(Value::as_str) {
        let parent_src = resolve_include(inc)?;
        load_merged_theme_doc(&parent_src, Some(inc), depth + 1, visited, resolve_include)?
    } else {
        MergedDoc::default()
    };

    if let Some(name) = obj.get("name").and_then(Value::as_str) {
        merged.name = Some(name.to_string());
    }
    if let Some(t) = obj.get("type").and_then(Value::as_str) {
        merged.theme_type = Some(t.to_string());
    }

    if let Some(colors) = obj.get("colors").and_then(Value::as_object) {
        for (k, v) in colors {
            if let Some(s) = v.as_str()
                && let Some(c) = Color::from_hex(s)
            {
                merged.colors.insert(k.clone(), c);
            }
        }
    }

    if let Some(rules) = obj.get("tokenColors").and_then(Value::as_array) {
        for rule in rules {
            let fg = rule
                .get("settings")
                .and_then(|s| s.get("foreground"))
                .and_then(Value::as_str)
                .and_then(Color::from_hex);
            let Some(fg) = fg else { continue };
            let scopes = extract_scopes(rule.get("scope"));
            if !scopes.is_empty() {
                merged.token_rules.push(TokenRule {
                    scopes,
                    foreground: Some(fg),
                });
            }
        }
    }

    if let Some(sem) = obj.get("semanticTokenColors").and_then(Value::as_object) {
        for (k, v) in sem {
            let hex = v
                .as_str()
                .or_else(|| v.get("foreground").and_then(Value::as_str));
            if let Some(s) = hex
                && let Some(c) = Color::from_hex(s)
            {
                merged.semantic.insert(k.clone(), c);
            }
        }
    }

    if let Some(key) = current_key {
        visited.remove(key);
    }

    Ok(merged)
}

fn extract_scopes(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => s
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split(','))
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn determine_kind(
    theme_type: Option<&str>,
    ui_theme_hint: Option<&str>,
    colors: &BTreeMap<String, Color>,
) -> ThemeKind {
    if let Some(t) = theme_type {
        let lower = t.to_ascii_lowercase();
        if lower.contains("light") {
            return ThemeKind::Light;
        }
        if lower.contains("dark") || lower == "hc" {
            return ThemeKind::Dark;
        }
    }
    if let Some(hint) = ui_theme_hint {
        let lower = hint.to_ascii_lowercase();
        if lower == "vs" || lower.contains("light") {
            return ThemeKind::Light;
        }
        if lower.contains("dark") || lower.contains("black") {
            return ThemeKind::Dark;
        }
    }
    if let Some(&bg) = colors.get("editor.background") {
        return if is_dark(bg) {
            ThemeKind::Dark
        } else {
            ThemeKind::Light
        };
    }
    ThemeKind::Dark
}

fn pick_color(colors: &BTreeMap<String, Color>, keys: &[&str], bg: Color) -> Option<Color> {
    for &k in keys {
        if let Some(&c) = colors.get(k) {
            return Some(c.composite_over(bg));
        }
    }
    None
}

fn pick_token(
    rules: &[TokenRule],
    semantic: &BTreeMap<String, Color>,
    target_scopes: &[&str],
    semantic_keys: &[&str],
    bg: Color,
) -> Option<Color> {
    let mut best_score = 0usize;
    let mut best_color: Option<Color> = None;

    for rule in rules {
        let Some(fg) = rule.foreground else { continue };
        for rule_scope in &rule.scopes {
            for &target in target_scopes {
                let score = scope_match_score(rule_scope, target);
                if score > 0 && score >= best_score {
                    best_score = score;
                    best_color = Some(fg.composite_over(bg));
                }
            }
        }
    }

    if best_color.is_some() {
        return best_color;
    }

    for &sk in semantic_keys {
        if let Some(&c) = semantic.get(sk) {
            return Some(c.composite_over(bg));
        }
    }
    None
}

/// Score how specifically `rule_scope` matches `target` (`0` = no match).
///
/// Exact matches score highest; a rule that is a dot-delimited prefix of
/// `target` scores proportional to its length; a more specific rule whose
/// prefix is `target` scores at a lower tier so broader targets still pick up
/// themed colors when no exact rule exists.
fn scope_match_score(rule_scope: &str, target: &str) -> usize {
    if rule_scope == target {
        return 10_000 + target.len();
    }
    if target.starts_with(rule_scope) && target.as_bytes().get(rule_scope.len()) == Some(&b'.') {
        return 1_000 + rule_scope.len();
    }
    if rule_scope.starts_with(target) && rule_scope.as_bytes().get(target.len()) == Some(&b'.') {
        return 100 + target.len();
    }
    0
}

fn map_vscode_to_palette(
    kind: ThemeKind,
    colors: &BTreeMap<String, Color>,
    rules: &[TokenRule],
    semantic: &BTreeMap<String, Color>,
) -> ThemePalette {
    let base_id = match kind {
        ThemeKind::Dark => "fulgurite-obsidian",
        ThemeKind::Light => "fulgurite-light",
    };
    let base = builtin_theme(base_id)
        .expect("built-in base theme must exist")
        .palette;

    let bg_surface = colors
        .get("editor.background")
        .copied()
        .map(|c| Color::rgb(c.r, c.g, c.b))
        .unwrap_or(base.bg_surface);
    let pole_dark = Color::rgb(0, 0, 0);
    let pole_light = Color::rgb(255, 255, 255);

    let bg_canvas = pick_color(
        colors,
        &[
            "sideBar.background",
            "activityBar.background",
            "editorGroupHeader.tabsBackground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| match kind {
        ThemeKind::Dark => bg_surface.mix(pole_dark, 0.22),
        ThemeKind::Light => bg_surface.mix(pole_dark, 0.05),
    });

    let bg_elevated = pick_color(
        colors,
        &[
            "titleBar.activeBackground",
            "editorWidget.background",
            "tab.inactiveBackground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| match kind {
        ThemeKind::Dark => bg_surface.mix(pole_light, 0.06),
        ThemeKind::Light => bg_surface.mix(pole_dark, 0.03),
    });

    let accent = pick_color(
        colors,
        &[
            "focusBorder",
            "button.background",
            "activityBarBadge.background",
            "textLink.foreground",
        ],
        bg_surface,
    )
    .unwrap_or(base.accent);

    let accent_fg = pick_color(
        colors,
        &["button.foreground", "activityBarBadge.foreground"],
        accent,
    )
    .unwrap_or_else(|| {
        if is_dark(accent) {
            Color::rgb(255, 255, 255)
        } else {
            Color::rgb(15, 23, 42)
        }
    });

    let bg_hover = pick_color(
        colors,
        &["list.hoverBackground", "editor.lineHighlightBackground"],
        bg_surface,
    )
    .unwrap_or_else(|| match kind {
        ThemeKind::Dark => bg_surface.mix(pole_light, 0.08),
        ThemeKind::Light => bg_surface.mix(pole_dark, 0.06),
    });

    let bg_selection = pick_color(
        colors,
        &[
            "editor.selectionBackground",
            "list.activeSelectionBackground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| bg_surface.mix(accent, 0.24));

    let bg_linked_highlight = pick_color(
        colors,
        &[
            "editor.wordHighlightBackground",
            "editor.selectionHighlightBackground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| bg_surface.mix(accent, 0.16));

    let border_subtle = pick_color(
        colors,
        &[
            "panel.border",
            "sideBar.border",
            "editorGroup.border",
            "tab.border",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| match kind {
        ThemeKind::Dark => bg_surface.mix(pole_light, 0.12),
        ThemeKind::Light => bg_surface.mix(pole_dark, 0.12),
    });

    let border_strong = pick_color(colors, &["contrastBorder", "input.border"], bg_surface)
        .unwrap_or_else(|| border_subtle.mix(accent, 0.35));

    let text_primary = pick_color(colors, &["editor.foreground", "foreground"], bg_surface)
        .unwrap_or(base.text_primary);
    let text_secondary = pick_color(
        colors,
        &[
            "descriptionForeground",
            "sideBar.foreground",
            "tab.inactiveForeground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| text_primary.mix(bg_surface, 0.28));
    let text_muted = pick_color(
        colors,
        &[
            "editorLineNumber.foreground",
            "disabledForeground",
            "input.placeholderForeground",
        ],
        bg_surface,
    )
    .unwrap_or_else(|| text_primary.mix(bg_surface, 0.48));

    // Syntax mapping from TextMate scopes & semantic tokens.
    let syntax_comment = pick_token(
        rules,
        semantic,
        &["comment", "comment.line", "comment.block"],
        &["comment"],
        bg_surface,
    )
    .unwrap_or(text_muted);

    let syntax_addr =
        pick_color(colors, &["editorLineNumber.foreground"], bg_surface).unwrap_or(syntax_comment);
    let syntax_bytes = syntax_addr.mix(bg_surface, 0.15);

    let syntax_mnem = pick_token(
        rules,
        semantic,
        &["keyword.operator", "keyword.other", "keyword"],
        &["operator", "keyword"],
        bg_surface,
    )
    .unwrap_or(text_primary);

    let syntax_flow = pick_token(
        rules,
        semantic,
        &["keyword.control.flow", "keyword.control", "keyword"],
        &["keyword"],
        bg_surface,
    )
    .unwrap_or(accent);

    let syntax_ret = pick_color(
        colors,
        &["editorError.foreground", "terminal.ansiRed"],
        bg_surface,
    )
    .or_else(|| {
        pick_token(
            rules,
            semantic,
            &["keyword.control.return", "invalid.illegal", "invalid"],
            &[],
            bg_surface,
        )
    })
    .unwrap_or(base.syntax_ret);

    let syntax_reg = pick_token(
        rules,
        semantic,
        &[
            "variable.parameter",
            "variable.language",
            "variable.other",
            "variable",
        ],
        &["parameter", "variable"],
        bg_surface,
    )
    .unwrap_or(base.syntax_reg);

    let syntax_imm = pick_token(
        rules,
        semantic,
        &["constant.numeric", "constant.language", "constant"],
        &["number", "enumMember"],
        bg_surface,
    )
    .unwrap_or(base.syntax_imm);

    let syntax_sym = pick_token(
        rules,
        semantic,
        &[
            "entity.name.function",
            "support.function",
            "meta.function-call",
        ],
        &["function", "method"],
        bg_surface,
    )
    .unwrap_or(base.syntax_sym);

    let syntax_string = pick_token(
        rules,
        semantic,
        &["string.quoted", "string"],
        &["string"],
        bg_surface,
    )
    .unwrap_or(base.syntax_string);

    let syntax_ir_op = pick_token(
        rules,
        semantic,
        &["storage.modifier", "storage.type", "keyword.control"],
        &["macro", "keyword"],
        bg_surface,
    )
    .unwrap_or(base.syntax_ir_op);

    let syntax_ir_type = pick_token(
        rules,
        semantic,
        &["entity.name.type", "support.type", "storage.type"],
        &["type", "struct", "class"],
        bg_surface,
    )
    .unwrap_or(base.syntax_ir_type);

    let syntax_mem = text_secondary.mix(text_primary, 0.45);

    let ansi_green = pick_color(
        colors,
        &[
            "terminal.ansiGreen",
            "gitDecoration.addedResourceForeground",
        ],
        bg_surface,
    )
    .unwrap_or(base.graph_edge_true);
    let ansi_red = pick_color(
        colors,
        &["terminal.ansiRed", "editorError.foreground"],
        bg_surface,
    )
    .unwrap_or(base.graph_edge_false);
    let ansi_blue = pick_color(
        colors,
        &["terminal.ansiBlue", "editorInfo.foreground"],
        bg_surface,
    )
    .unwrap_or(accent);
    let ansi_amber = pick_color(
        colors,
        &["terminal.ansiYellow", "editorWarning.foreground"],
        bg_surface,
    )
    .unwrap_or(base.graph_edge_indirect);
    let ansi_info = pick_color(
        colors,
        &["terminal.ansiMagenta", "terminal.ansiCyan"],
        bg_surface,
    )
    .unwrap_or(base.badge_info);

    let mut palette = ThemePalette {
        bg_canvas,
        bg_surface,
        bg_elevated,
        bg_hover,
        bg_selection,
        bg_linked_highlight,
        border_subtle,
        border_strong,
        text_primary,
        text_secondary,
        text_muted,
        accent,
        accent_fg,
        syntax_addr,
        syntax_bytes,
        syntax_mnem,
        syntax_flow,
        syntax_ret,
        syntax_reg,
        syntax_imm,
        syntax_sym,
        syntax_string,
        syntax_comment,
        syntax_ir_op,
        syntax_ir_type,
        syntax_mem,
        graph_edge_true: ansi_green,
        graph_edge_false: ansi_red,
        graph_edge_uncond: ansi_blue,
        graph_edge_indirect: ansi_amber,
        graph_block_bg: bg_surface.mix(bg_elevated, 0.35),
        graph_block_header: bg_elevated,
        conf_certain: ansi_green,
        conf_high: syntax_reg,
        conf_medium: ansi_amber,
        conf_low: ansi_red,
        badge_info: ansi_info,
    };

    enforce_palette_contrast(&mut palette);
    palette
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_jsonc_preserves_urls_and_removes_comments_and_trailing_commas() {
        let raw = "\u{feff}{\n  // line comment\n  \"url\": \"https://example.com//a/*b*/\",\n  /* block\n     comment */\n  \"arr\": [1, 2, ],\n}\n";
        let clean = strip_jsonc(raw).unwrap();
        let val: Value = serde_json::from_str(&clean).unwrap();
        assert_eq!(val["url"], "https://example.com//a/*b*/");
        assert_eq!(val["arr"][1], 2);
    }

    #[test]
    fn strip_jsonc_rejects_unterminated_block_comment() {
        assert!(strip_jsonc("{ /* oops }").is_err());
    }
}
