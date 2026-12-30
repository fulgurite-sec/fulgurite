// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Theme-aware rich-text formatting for Disassembly and LIR/MIR rows, plus
//! exact provenance (`origin_vas`) parsing for synchronized cursor highlighting.

use fg_service::disasm::Line;
use fg_service::hex::HexByteState;
use fg_service::ir::{Flow, IrFunctionReport, TokenKind};
use fg_theme::ThemePalette;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Structured disassembly listing row cached in `DisasmListModel`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisasmRowData {
    /// `"region"`, `"label"`, `"insn"`, or `"bad"`.
    pub row_kind: &'static str,
    /// Virtual address of this row.
    pub va: u64,
    /// Raw machine-code byte length (`0` for labels/regions).
    pub byte_len: usize,
    /// Formatted hex bytes (empty for labels/regions).
    pub bytes_hex: String,
    /// Typed tokens for theme-reactive rich-text rendering.
    pub tokens: Vec<(TokenKind, String)>,
    /// Control-flow classification of the instruction, if `row_kind == "insn"`.
    pub flow: Option<Flow>,
    /// Plain text representation (for clipboard/search).
    pub plain_text: String,
    /// Direct branch/call target VA if navigable on double-click.
    pub target_va: Option<u64>,
    /// True if a label starts inside this instruction.
    pub overlaps_label: bool,
    /// Optional analyst comment attached to `va`.
    pub comment: Option<String>,
}

impl DisasmRowData {
    /// Converts one `fg_service::disasm::Line` into a structured GUI row.
    #[must_use]
    pub fn from_line(line: &Line) -> Self {
        match line {
            Line::Region { name, start, end } => Self {
                row_kind: "region",
                va: start.0,
                byte_len: 0,
                bytes_hex: String::new(),
                tokens: Vec::new(),
                flow: None,
                plain_text: format!("{name}  [0x{:x}..0x{:x})", start.0, end.0),
                target_va: None,
                overlaps_label: false,
                comment: None,
            },
            Line::Label { va, names, .. } => {
                let label = names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:x}", va.0));
                Self {
                    row_kind: "label",
                    va: va.0,
                    byte_len: 0,
                    bytes_hex: String::new(),
                    tokens: Vec::new(),
                    flow: None,
                    plain_text: format!("{label}:"),
                    target_va: None,
                    overlaps_label: false,
                    comment: None,
                }
            }
            Line::Insn(il) => {
                let raw = il.insn.bytes.as_slice();
                let mut bytes_hex = String::with_capacity(raw.len() * 3);
                for (i, b) in raw.iter().enumerate() {
                    if i > 0 {
                        bytes_hex.push(' ');
                    }
                    let _ = write!(bytes_hex, "{b:02x}");
                }
                let mut plain_text = String::new();
                let mut tokens = Vec::with_capacity(il.tokens.len());
                for tok in &il.tokens {
                    plain_text.push_str(&tok.text);
                    tokens.push((tok.kind, tok.text.clone()));
                }
                let target_va = match il.insn.flow {
                    Flow::Call { target } | Flow::Jump { target } | Flow::Branch { target } => {
                        Some(target.0)
                    }
                    _ => None,
                };
                Self {
                    row_kind: "insn",
                    va: il.insn.va.0,
                    byte_len: raw.len(),
                    bytes_hex,
                    tokens,
                    flow: Some(il.insn.flow),
                    plain_text,
                    target_va,
                    overlaps_label: il.overlaps_label,
                    comment: None,
                }
            }
            Line::Bad { va, bytes, error } => {
                let mut bytes_hex = String::with_capacity(bytes.len() * 3);
                for (i, b) in bytes.iter().enumerate() {
                    if i > 0 {
                        bytes_hex.push(' ');
                    }
                    let _ = write!(bytes_hex, "{b:02x}");
                }
                Self {
                    row_kind: "bad",
                    va: va.0,
                    byte_len: bytes.len(),
                    bytes_hex,
                    tokens: Vec::new(),
                    flow: None,
                    plain_text: format!("db ({error})"),
                    target_va: None,
                    overlaps_label: false,
                    comment: None,
                }
            }
            _ => Self {
                row_kind: "bad",
                va: 0,
                byte_len: 0,
                bytes_hex: String::new(),
                tokens: Vec::new(),
                flow: None,
                plain_text: String::new(),
                target_va: None,
                overlaps_label: false,
                comment: None,
            },
        }
    }
}

/// Structured LIR/MIR row with exact originating machine instruction VAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrRowData {
    /// `"slot"`, `"block"`, or `"inst"`.
    pub row_kind: &'static str,
    /// Clean IR text with any trailing `; [pass @0x...]` stripped.
    pub code_text: String,
    /// All machine instruction VAs that produced or contributed to this row.
    pub origin_vas: Vec<u64>,
    /// First VA in `origin_vas`, shown in the right-hand gutter.
    pub primary_va: Option<u64>,
    /// Provenance badge (e.g. `"[mir.sccp <- v12]"`) shown when Origins toggle is ON.
    pub origin_badge: String,
}

/// Escapes HTML special characters for Qt `Text.RichText` rendering.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders one disassembly row as Qt RichText HTML using `palette`.
#[must_use]
pub fn render_disasm_html(row: &DisasmRowData, palette: &ThemePalette) -> String {
    match row.row_kind {
        "region" => format!(
            "<span style=\"color:{};font-weight:600;\">{}</span>",
            palette.text_secondary.to_hex_rgb(),
            escape_html(&row.plain_text)
        ),
        "label" => format!(
            "<span style=\"color:{};font-weight:600;\">{}</span>",
            palette.syntax_sym.to_hex_rgb(),
            escape_html(&row.plain_text)
        ),
        "bad" => format!(
            "<span style=\"color:{};\">{}</span>",
            palette.conf_low.to_hex_rgb(),
            escape_html(&row.plain_text)
        ),
        _ => {
            let mut out = String::with_capacity(row.plain_text.len() * 3);
            let mnem_color = match row.flow {
                Some(
                    Flow::Call { .. }
                    | Flow::IndirectCall
                    | Flow::Jump { .. }
                    | Flow::Branch { .. }
                    | Flow::IndirectJump,
                ) => palette.syntax_flow.to_hex_rgb(),
                Some(Flow::Return | Flow::Trap | Flow::Interrupt) => {
                    palette.syntax_ret.to_hex_rgb()
                }
                _ => palette.syntax_mnem.to_hex_rgb(),
            };
            let reg_color = palette.syntax_reg.to_hex_rgb();
            let imm_color = palette.syntax_imm.to_hex_rgb();
            let sym_color = palette.syntax_sym.to_hex_rgb();
            let mem_color = palette.syntax_mem.to_hex_rgb();
            let comment_color = palette.syntax_comment.to_hex_rgb();

            for (kind, text) in &row.tokens {
                match kind {
                    TokenKind::Space => {
                        for ch in text.chars() {
                            if ch == ' ' {
                                out.push_str("&nbsp;");
                            } else {
                                out.push(ch);
                            }
                        }
                    }
                    TokenKind::Prefix | TokenKind::Mnemonic => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{mnem_color};font-weight:600;\">{}</span>",
                            escape_html(text)
                        );
                    }
                    TokenKind::Register => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{reg_color};\">{}</span>",
                            escape_html(text)
                        );
                    }
                    TokenKind::Number | TokenKind::Address => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{imm_color};\">{}</span>",
                            escape_html(text)
                        );
                    }
                    TokenKind::Symbol => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{sym_color};font-weight:500;\">{}</span>",
                            escape_html(text)
                        );
                    }
                    TokenKind::Comment => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{comment_color};font-style:italic;\">{}</span>",
                            escape_html(text)
                        );
                    }
                    _ => {
                        let _ = write!(
                            out,
                            "<span style=\"color:{mem_color};\">{}</span>",
                            escape_html(text)
                        );
                    }
                }
            }
            if let Some(ref cmt) = row.comment
                && !cmt.trim().is_empty()
            {
                let _ = write!(
                    out,
                    "&nbsp;&nbsp;<span style=\"color:{comment_color};font-style:italic;\">; {}</span>",
                    escape_html(cmt.trim())
                );
            }
            out
        }
    }
}

/// Renders one 16-byte hex row as Qt RichText HTML, highlighting bytes inside
/// `[sel_start, sel_end)` with high-contrast theme colors.
#[must_use]
pub fn render_hex_bytes_html(
    bytes: &[u8],
    states: &[HexByteState],
    row_va: u64,
    sel_start: u64,
    sel_end: u64,
    palette: &ThemePalette,
) -> String {
    let mut out = String::with_capacity(bytes.len() * 48);
    let accent_bg = palette.accent.to_hex_rgb();
    let accent_fg = palette.accent_fg.to_hex_rgb();
    let text_primary = palette.text_primary.to_hex_rgb();
    let text_muted = palette.text_muted.to_hex_rgb();
    let bss_color = palette.syntax_bytes.to_hex_rgb();

    for (idx, (&b, &st)) in bytes.iter().zip(states.iter()).enumerate() {
        if idx > 0 {
            out.push_str("&nbsp;");
            if idx == 8 {
                out.push_str("&nbsp;");
            }
        }
        let va = row_va.saturating_add(idx as u64);
        let selected = sel_start < sel_end && va >= sel_start && va < sel_end;
        let cell = match st {
            HexByteState::Unmapped => "--".to_string(),
            HexByteState::Mapped | HexByteState::BssZero => format!("{b:02x}"),
        };
        if selected {
            let _ = write!(
                out,
                "<span style=\"background-color:{accent_bg};color:{accent_fg};font-weight:700;\">{cell}</span>"
            );
        } else {
            let color = match st {
                HexByteState::Mapped if b == 0 => &text_muted,
                HexByteState::Mapped => &text_primary,
                HexByteState::BssZero => &bss_color,
                HexByteState::Unmapped => &text_muted,
            };
            let _ = write!(out, "<span style=\"color:{color};\">{cell}</span>");
        }
    }
    out
}

/// Renders one 16-byte ASCII preview column as Qt RichText HTML, highlighting
/// bytes inside `[sel_start, sel_end)`.
#[must_use]
pub fn render_hex_ascii_html(
    bytes: &[u8],
    states: &[HexByteState],
    row_va: u64,
    sel_start: u64,
    sel_end: u64,
    palette: &ThemePalette,
) -> String {
    let mut out = String::with_capacity(bytes.len() * 40);
    let accent_bg = palette.accent.to_hex_rgb();
    let accent_fg = palette.accent_fg.to_hex_rgb();
    let text_primary = palette.text_primary.to_hex_rgb();
    let text_muted = palette.text_muted.to_hex_rgb();

    for (idx, (&b, &st)) in bytes.iter().zip(states.iter()).enumerate() {
        let va = row_va.saturating_add(idx as u64);
        let selected = sel_start < sel_end && va >= sel_start && va < sel_end;
        let printable = st == HexByteState::Mapped && matches!(b, 0x20..=0x7e);
        let ch = if printable { b as char } else { '.' };
        let escaped = match ch {
            ' ' => "&nbsp;".to_string(),
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            _ => ch.to_string(),
        };
        if selected {
            let _ = write!(
                out,
                "<span style=\"background-color:{accent_bg};color:{accent_fg};font-weight:700;\">{escaped}</span>"
            );
        } else {
            let color = if printable {
                &text_primary
            } else {
                &text_muted
            };
            let _ = write!(out, "<span style=\"color:{color};\">{escaped}</span>");
        }
    }
    out
}

/// Parses `report.body_text` (formatted with `show_origins: true`) into structured
/// IR rows with exact originating instruction VAs.
#[must_use]
pub fn parse_ir_rows(report: &IrFunctionReport) -> Vec<IrRowData> {
    let mut rows = Vec::new();
    for raw_line in report.body_text.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("slot ") {
            rows.push(IrRowData {
                row_kind: "slot",
                code_text: trimmed.to_string(),
                origin_vas: vec![report.entry.0],
                primary_va: Some(report.entry.0),
                origin_badge: String::new(),
            });
            continue;
        }
        if trimmed.starts_with("bb") && trimmed.ends_with(':') {
            let va = parse_first_at_hex(trimmed);
            rows.push(IrRowData {
                row_kind: "block",
                code_text: trimmed.to_string(),
                origin_vas: va.into_iter().collect(),
                primary_va: va,
                origin_badge: String::new(),
            });
            continue;
        }

        // Instruction line: optional trailing `  ; [pass @0x1,0x2 <- vN]`
        let (code_part, origin_vas, origin_badge) = split_origin_comment(trimmed);
        let primary_va = origin_vas.first().copied();
        rows.push(IrRowData {
            row_kind: "inst",
            code_text: code_part.to_string(),
            origin_vas,
            primary_va,
            origin_badge,
        });
    }
    rows
}

fn parse_first_at_hex(s: &str) -> Option<u64> {
    let idx = s.find("@0x")?;
    let rest = &s[idx + 3..];
    let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.is_empty() {
        None
    } else {
        u64::from_str_radix(&hex, 16).ok()
    }
}

fn split_origin_comment(line: &str) -> (&str, Vec<u64>, String) {
    let Some(idx) = line.rfind("  ; [") else {
        return (line, Vec::new(), String::new());
    };
    let code = line[..idx].trim_end();
    let comment = line[idx + 4..].trim();
    if !comment.starts_with('[') || !comment.ends_with(']') {
        return (line, Vec::new(), String::new());
    }
    let inner = &comment[1..comment.len() - 1];
    let mut vas = Vec::new();
    let mut badge_parts = Vec::new();

    for token in inner.split_whitespace() {
        if let Some(at_list) = token.strip_prefix('@') {
            for part in at_list.split(',') {
                if let Some(hex) = part.strip_prefix("0x")
                    && let Ok(va) = u64::from_str_radix(hex, 16)
                {
                    vas.push(va);
                }
            }
        } else {
            badge_parts.push(token);
        }
    }

    let origin_badge = if badge_parts.is_empty() {
        String::new()
    } else {
        format!("[{}]", badge_parts.join(" "))
    };
    (code, vas, origin_badge)
}

/// Renders one IR row as Qt RichText HTML using `palette`.
#[must_use]
pub fn render_ir_html(row: &IrRowData, palette: &ThemePalette, show_origins: bool) -> String {
    match row.row_kind {
        "slot" => format!(
            "<span style=\"color:{};\">{}</span>",
            palette.text_secondary.to_hex_rgb(),
            escape_html(&row.code_text)
        ),
        "block" => {
            let flow = palette.syntax_flow.to_hex_rgb();
            let addr = palette.syntax_addr.to_hex_rgb();
            let muted = palette.text_muted.to_hex_rgb();
            let mut out = String::new();
            for (i, tok) in row.code_text.split(' ').enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                if tok.starts_with("bb") {
                    let _ = write!(
                        out,
                        "<span style=\"color:{flow};font-weight:600;\">{}</span>",
                        escape_html(tok)
                    );
                } else if tok.starts_with("@0x") {
                    let _ = write!(
                        out,
                        "<span style=\"color:{addr};\">{}</span>",
                        escape_html(tok)
                    );
                } else {
                    let _ = write!(
                        out,
                        "<span style=\"color:{muted};\">{}</span>",
                        escape_html(tok)
                    );
                }
            }
            out
        }
        _ => {
            let mut out = highlight_ir_expr(&row.code_text, palette);
            if show_origins && !row.origin_badge.is_empty() {
                let _ = write!(
                    out,
                    "&nbsp;&nbsp;<span style=\"color:{};font-style:italic;\">{}</span>",
                    palette.syntax_comment.to_hex_rgb(),
                    escape_html(&row.origin_badge)
                );
            }
            out
        }
    }
}

fn highlight_ir_expr(code: &str, palette: &ThemePalette) -> String {
    let op_color = palette.syntax_ir_op.to_hex_rgb();
    let flow_color = palette.syntax_flow.to_hex_rgb();
    let ret_color = palette.syntax_ret.to_hex_rgb();
    let type_color = palette.syntax_ir_type.to_hex_rgb();
    let reg_color = palette.syntax_reg.to_hex_rgb();
    let imm_color = palette.syntax_imm.to_hex_rgb();
    let sym_color = palette.syntax_sym.to_hex_rgb();
    let text_color = palette.text_primary.to_hex_rgb();
    let mem_color = palette.syntax_mem.to_hex_rgb();

    let mut out = String::with_capacity(code.len() * 3);
    let bytes = code.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = code[i..].chars().next().unwrap_or(' ');
        if ch == '<'
            && let Some(end_rel) = code[i..].find('>')
        {
            let sym = &code[i..=i + end_rel];
            let _ = write!(
                out,
                "<span style=\"color:{sym_color};font-weight:500;\">{}</span>",
                escape_html(sym)
            );
            i += end_rel + 1;
            continue;
        }
        if ch == '.' && i + 1 < bytes.len() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let suffix = &code[start..i];
            let _ = write!(
                out,
                "<span style=\"color:{type_color};\">{}</span>",
                escape_html(suffix)
            );
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &code[start..i];
            let color = classify_ir_word(
                word,
                &op_color,
                &flow_color,
                &ret_color,
                &reg_color,
                &text_color,
            );
            let _ = write!(
                out,
                "<span style=\"color:{color};\">{}</span>",
                escape_html(word)
            );
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            if code[i..].starts_with("0x") || code[i..].starts_with("0X") {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num = &code[start..i];
            let _ = write!(
                out,
                "<span style=\"color:{imm_color};\">{}</span>",
                escape_html(num)
            );
            continue;
        }
        if ch == ' ' {
            out.push(' ');
        } else {
            let _ = write!(
                out,
                "<span style=\"color:{mem_color};\">{}</span>",
                escape_html(&ch.to_string())
            );
        }
        i += ch.len_utf8();
    }

    out
}

fn classify_ir_word<'a>(
    word: &str,
    op_color: &'a str,
    flow_color: &'a str,
    ret_color: &'a str,
    reg_color: &'a str,
    text_color: &'a str,
) -> &'a str {
    match word {
        "br" | "br_cond" | "cbr" | "jmp" | "call" | "call_ind" | "switch" => flow_color,
        "ret" | "trap" | "unreachable" => ret_color,
        "load" | "store" | "phi" | "param" | "read" | "write" | "const" | "add" | "sub" | "mul"
        | "udiv" | "sdiv" | "urem" | "srem" | "and" | "or" | "xor" | "shl" | "shr" | "sar"
        | "rol" | "ror" | "neg" | "not" | "zext" | "sext" | "trunc" | "extract" | "insert"
        | "cmp" | "icmp" | "fcmp" | "select" | "intrinsic" | "fadd" | "fsub" | "fmul" | "fdiv"
        | "fsqrt" | "fcvt" | "bitcast" | "stack_addr" => op_color,
        _ if is_ssa_or_slot(word) => reg_color,
        _ if word.starts_with("bb") && word[2..].bytes().all(|b| b.is_ascii_digit()) => flow_color,
        _ => text_color,
    }
}

fn is_ssa_or_slot(word: &str) -> bool {
    let bytes = word.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'v' | b's' | b't')
        && bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    matches!(
        word,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "sp"
            | "fp"
            | "lr"
            | "pc"
    )
}

/// Renders one CFG basic-block assembly line as Qt `Text.StyledText` (`<font color="...">`,
/// `<b>`, `<i>`, `&nbsp;`) so `Text.FixedHeight` line spacing is deterministic.
#[must_use]
pub fn render_graph_asm_line_styled(
    va: u64,
    tokens: &[(TokenKind, String)],
    flow: Option<Flow>,
    plain_text: &str,
    comment: Option<&str>,
    palette: &ThemePalette,
) -> String {
    let addr_color = palette.syntax_addr.to_hex_rgb();
    let mut out = String::with_capacity(plain_text.len() * 3 + 48);
    let _ = write!(
        out,
        "<font color=\"{addr_color}\">{va:x}</font>&nbsp;&nbsp;"
    );

    if tokens.is_empty() {
        let color = if plain_text.starts_with("<bad:") {
            palette.conf_low.to_hex_rgb()
        } else {
            palette.text_primary.to_hex_rgb()
        };
        let _ = write!(
            out,
            "<font color=\"{color}\">{}</font>",
            escape_html(plain_text)
        );
    } else {
        let mnem_color = match flow {
            Some(
                Flow::Call { .. }
                | Flow::IndirectCall
                | Flow::Jump { .. }
                | Flow::Branch { .. }
                | Flow::IndirectJump,
            ) => palette.syntax_flow.to_hex_rgb(),
            Some(Flow::Return | Flow::Trap | Flow::Interrupt) => palette.syntax_ret.to_hex_rgb(),
            _ => palette.syntax_mnem.to_hex_rgb(),
        };
        let reg_color = palette.syntax_reg.to_hex_rgb();
        let imm_color = palette.syntax_imm.to_hex_rgb();
        let sym_color = palette.syntax_sym.to_hex_rgb();
        let mem_color = palette.syntax_mem.to_hex_rgb();
        let comment_color = palette.syntax_comment.to_hex_rgb();

        for (kind, text) in tokens {
            match kind {
                TokenKind::Space => {
                    for ch in text.chars() {
                        if ch == ' ' {
                            out.push_str("&nbsp;");
                        } else {
                            out.push(ch);
                        }
                    }
                }
                TokenKind::Prefix | TokenKind::Mnemonic => {
                    let _ = write!(
                        out,
                        "<b><font color=\"{mnem_color}\">{}</font></b>",
                        escape_html(text)
                    );
                }
                TokenKind::Register => {
                    let _ = write!(
                        out,
                        "<font color=\"{reg_color}\">{}</font>",
                        escape_html(text)
                    );
                }
                TokenKind::Number | TokenKind::Address => {
                    let _ = write!(
                        out,
                        "<font color=\"{imm_color}\">{}</font>",
                        escape_html(text)
                    );
                }
                TokenKind::Symbol => {
                    let _ = write!(
                        out,
                        "<font color=\"{sym_color}\">{}</font>",
                        escape_html(text)
                    );
                }
                TokenKind::Comment => {
                    let _ = write!(
                        out,
                        "<i><font color=\"{comment_color}\">{}</font></i>",
                        escape_html(text)
                    );
                }
                _ => {
                    let _ = write!(
                        out,
                        "<font color=\"{mem_color}\">{}</font>",
                        escape_html(text)
                    );
                }
            }
        }
    }

    if let Some(cmt) = comment
        && !cmt.trim().is_empty()
    {
        let comment_color = palette.syntax_comment.to_hex_rgb();
        let _ = write!(
            out,
            "&nbsp;&nbsp;<i><font color=\"{comment_color}\">; {}</font></i>",
            escape_html(cmt.trim())
        );
    }

    out
}

/// Renders one CFG basic-block MIR/LIR line as Qt `Text.StyledText`.
#[must_use]
pub fn render_graph_ir_line_styled(
    row: &IrRowData,
    palette: &ThemePalette,
    show_origins: bool,
) -> String {
    let op_color = palette.syntax_ir_op.to_hex_rgb();
    let flow_color = palette.syntax_flow.to_hex_rgb();
    let ret_color = palette.syntax_ret.to_hex_rgb();
    let type_color = palette.syntax_ir_type.to_hex_rgb();
    let reg_color = palette.syntax_reg.to_hex_rgb();
    let imm_color = palette.syntax_imm.to_hex_rgb();
    let sym_color = palette.syntax_sym.to_hex_rgb();
    let text_color = palette.text_primary.to_hex_rgb();
    let mem_color = palette.syntax_mem.to_hex_rgb();

    let code = row.code_text.as_str();
    let mut out = String::with_capacity(code.len() * 3 + 32);
    let bytes = code.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = code[i..].chars().next().unwrap_or(' ');
        if ch == '<'
            && let Some(end_rel) = code[i..].find('>')
        {
            let sym = &code[i..=i + end_rel];
            let _ = write!(
                out,
                "<font color=\"{sym_color}\">{}</font>",
                escape_html(sym)
            );
            i += end_rel + 1;
            continue;
        }
        if ch == '.' && i + 1 < bytes.len() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let suffix = &code[start..i];
            let _ = write!(
                out,
                "<font color=\"{type_color}\">{}</font>",
                escape_html(suffix)
            );
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &code[start..i];
            let color = classify_ir_word(
                word,
                &op_color,
                &flow_color,
                &ret_color,
                &reg_color,
                &text_color,
            );
            let _ = write!(out, "<font color=\"{color}\">{}</font>", escape_html(word));
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            if code[i..].starts_with("0x") || code[i..].starts_with("0X") {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num = &code[start..i];
            let _ = write!(
                out,
                "<font color=\"{imm_color}\">{}</font>",
                escape_html(num)
            );
            continue;
        }
        if ch == ' ' {
            out.push_str("&nbsp;");
        } else {
            let _ = write!(
                out,
                "<font color=\"{mem_color}\">{}</font>",
                escape_html(&ch.to_string())
            );
        }
        i += ch.len_utf8();
    }

    if show_origins && !row.origin_badge.is_empty() {
        let comment_color = palette.syntax_comment.to_hex_rgb();
        let _ = write!(
            out,
            "&nbsp;&nbsp;<i><font color=\"{comment_color}\">{}</font></i>",
            escape_html(&row.origin_badge)
        );
    }

    out
}

/// Groups parsed `IrRowData` instructions by CFG basic-block start VA.
///
/// `block_ranges` should be sorted `(start_va, end_va)` pairs from the function's
/// CFG. Uses `"block"` header addresses (`bbN @0x...`) first, falling back to
/// matching instruction `origin_vas` / `primary_va` against `[start, end)`.
#[must_use]
pub fn group_ir_rows_by_block(
    ir_rows: &[IrRowData],
    block_ranges: &[(u64, u64)],
) -> BTreeMap<u64, Vec<IrRowData>> {
    let mut grouped: BTreeMap<u64, Vec<IrRowData>> = BTreeMap::new();
    let mut current_block: Option<u64> = None;

    let find_block_for_va = |va: u64| -> Option<u64> {
        block_ranges
            .iter()
            .find(|&&(start, end)| va >= start && va < end)
            .map(|&(start, _)| start)
            .or_else(|| {
                block_ranges
                    .iter()
                    .find(|&&(start, _)| start == va)
                    .map(|&(start, _)| start)
            })
    };

    for row in ir_rows {
        match row.row_kind {
            "block" => {
                current_block = row.primary_va.and_then(find_block_for_va);
            }
            "inst" => {
                let target = current_block.or_else(|| {
                    row.origin_vas
                        .iter()
                        .copied()
                        .find_map(find_block_for_va)
                        .or_else(|| row.primary_va.and_then(find_block_for_va))
                });
                if let Some(blk_va) = target {
                    grouped.entry(blk_va).or_default().push(row.clone());
                }
            }
            _ => {}
        }
    }

    grouped
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_theme::default_theme;

    #[test]
    fn html_escaping_handles_angle_brackets_and_quotes() {
        assert_eq!(
            escape_html("a <b & \"c\">"),
            "a &lt;b &amp; &quot;c&quot;&gt;"
        );
    }

    #[test]
    fn split_origin_comment_extracts_multiple_vas_and_badge() {
        let (code, vas, badge) =
            split_origin_comment("v14 = load.i32(v11)  ; [mir.sccp @0x402168,0x40216f <- v12]");
        assert_eq!(code, "v14 = load.i32(v11)");
        assert_eq!(vas, vec![0x402168, 0x40216f]);
        assert_eq!(badge, "[mir.sccp <- v12]");
    }

    #[test]
    fn render_disasm_and_ir_respect_palette_and_origins_toggle() {
        let pal = default_theme().palette;
        let drow = DisasmRowData {
            row_kind: "insn",
            va: 0x401000,
            byte_len: 5,
            bytes_hex: "e8 10 00 00 00".into(),
            tokens: vec![
                (TokenKind::Mnemonic, "call".into()),
                (TokenKind::Space, " ".into()),
                (TokenKind::Symbol, "<puts@plt>".into()),
            ],
            flow: Some(Flow::Call {
                target: fg_service::core::Va(0x401015),
            }),
            plain_text: "call <puts@plt>".into(),
            target_va: Some(0x401015),
            overlaps_label: false,
            comment: Some("log banner <v1>".into()),
        };
        let html = render_disasm_html(&drow, &pal);
        assert!(html.contains(&pal.syntax_flow.to_hex_rgb()));
        assert!(html.contains("&lt;puts@plt&gt;"));
        assert!(html.contains("; log banner &lt;v1&gt;"));

        let ir_row = IrRowData {
            row_kind: "inst",
            code_text: "v14 = load.i32(0x402000 <magic>)".into(),
            origin_vas: vec![0x402168],
            primary_va: Some(0x402168),
            origin_badge: "[mir.sccp <- v12]".into(),
        };
        let hidden = render_ir_html(&ir_row, &pal, false);
        assert!(!hidden.contains("mir.sccp"));
        let shown = render_ir_html(&ir_row, &pal, true);
        assert!(shown.contains("mir.sccp"));
    }

    #[test]
    fn hex_highlighting_marks_exact_selected_byte_range() {
        let pal = default_theme().palette;
        let bytes = [
            0x48, 0x89, 0xe5, 0x41, 0x42, 0x00, 0x00, 0x00, 0x50, 0x51, 0x52, 0x53, 0x00, 0x00,
            0x00, 0x00,
        ];
        let mut states = [HexByteState::Mapped; 16];
        states[14] = HexByteState::BssZero;
        states[15] = HexByteState::Unmapped;

        let hex_html = render_hex_bytes_html(&bytes, &states, 0x401000, 0x401002, 0x401005, &pal);
        assert!(hex_html.contains("background-color:"));
        assert!(hex_html.contains(">e5<"));
        assert!(hex_html.contains(">41<"));
        assert!(hex_html.contains(">42<"));
        assert!(hex_html.contains(">--<"));

        let asc_html = render_hex_ascii_html(&bytes, &states, 0x401000, 0x401003, 0x401005, &pal);
        assert!(asc_html.contains("background-color:"));
        assert!(asc_html.contains(">A<"));
        assert!(asc_html.contains(">B<"));
    }

    #[test]
    fn graph_styled_text_uses_font_tags_and_groups_ir_blocks() {
        let pal = default_theme().palette;
        let asm = render_graph_asm_line_styled(
            0x402140,
            &[
                (TokenKind::Mnemonic, "call".into()),
                (TokenKind::Space, " ".into()),
                (TokenKind::Symbol, "<foo&bar>".into()),
            ],
            Some(Flow::Call {
                target: fg_service::core::Va(0x402200),
            }),
            "call <foo&bar>",
            Some("check <ok>"),
            &pal,
        );
        assert!(asm.contains("<font color="));
        assert!(!asm.contains("style="));
        assert!(asm.contains("&lt;foo&amp;bar&gt;"));
        assert!(asm.contains("; check &lt;ok&gt;"));

        let ir_rows = vec![
            IrRowData {
                row_kind: "block",
                code_text: "bb0 @0x402140:".into(),
                origin_vas: vec![0x402140],
                primary_va: Some(0x402140),
                origin_badge: String::new(),
            },
            IrRowData {
                row_kind: "inst",
                code_text: "v1 = add.i64(v0, 0x8)".into(),
                origin_vas: vec![0x402144],
                primary_va: Some(0x402144),
                origin_badge: "[mir.sccp]".into(),
            },
            IrRowData {
                row_kind: "block",
                code_text: "bb1 @0x402160:".into(),
                origin_vas: vec![0x402160],
                primary_va: Some(0x402160),
                origin_badge: String::new(),
            },
            IrRowData {
                row_kind: "inst",
                code_text: "ret v1".into(),
                origin_vas: vec![0x402164],
                primary_va: Some(0x402164),
                origin_badge: String::new(),
            },
        ];
        let ir_styled = render_graph_ir_line_styled(&ir_rows[1], &pal, true);
        assert!(ir_styled.contains("<font color="));
        assert!(!ir_styled.contains("style="));
        assert!(ir_styled.contains("[mir.sccp]"));

        let ranges = [(0x402140, 0x402158), (0x402160, 0x402168)];
        let grouped = group_ir_rows_by_block(&ir_rows, &ranges);
        assert_eq!(grouped.get(&0x402140).map(Vec::len), Some(1));
        assert_eq!(grouped.get(&0x402160).map(Vec::len), Some(1));
    }
}
