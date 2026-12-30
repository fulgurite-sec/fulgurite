// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Fulgurite theme engine.
//!
//! Provides:
//! - 24 curated built-in dark and light palettes ([`builtin`]);
//! - exact WCAG 2.1 contrast calculation and automatic readability repair
//!   ([`contrast`]);
//! - a pure-Rust, bounds-checked `.vsix` (ZIP + RFC 1951 Deflate + CRC-32)
//!   reader ([`zip`]);
//! - a JSONC parser and deterministic VS Code theme / `.vsix` importer
//!   ([`vscode`]);
//! - the Open VSX search/download protocol and URL allowlist validator
//!   ([`openvsx`]);
//! - atomic local theme persistence under the user's XDG data directory
//!   ([`store`]).

pub mod builtin;
pub mod contrast;
pub mod openvsx;
pub mod store;
pub mod vscode;
pub mod zip;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::path::PathBuf;

pub use builtin::{BUILTIN_COUNT, builtin_theme, builtin_themes, default_theme};
pub use store::ThemeRegistry;

/// An 8-bit-per-channel sRGB color with alpha.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Color {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0` = transparent, `255` = opaque).
    pub a: u8,
}

impl Color {
    /// Construct an opaque sRGB color.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Construct an sRGB color with explicit alpha.
    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Parse a CSS-style hex color (`#RGB`, `#RGBA`, `#RRGGBB`, or `#RRGGBBAA`),
    /// with or without a leading `#`.
    #[must_use]
    pub fn from_hex(input: &str) -> Option<Self> {
        let s = input.trim();
        let hex = s.strip_prefix('#').unwrap_or(s);
        let bytes = hex.as_bytes();
        match bytes.len() {
            3 => {
                let r = nibble(bytes[0])?;
                let g = nibble(bytes[1])?;
                let b = nibble(bytes[2])?;
                Some(Self::rgb(r * 17, g * 17, b * 17))
            }
            4 => {
                let r = nibble(bytes[0])?;
                let g = nibble(bytes[1])?;
                let b = nibble(bytes[2])?;
                let a = nibble(bytes[3])?;
                Some(Self::rgba(r * 17, g * 17, b * 17, a * 17))
            }
            6 => {
                let r = hex_byte(bytes[0], bytes[1])?;
                let g = hex_byte(bytes[2], bytes[3])?;
                let b = hex_byte(bytes[4], bytes[5])?;
                Some(Self::rgb(r, g, b))
            }
            8 => {
                let r = hex_byte(bytes[0], bytes[1])?;
                let g = hex_byte(bytes[2], bytes[3])?;
                let b = hex_byte(bytes[4], bytes[5])?;
                let a = hex_byte(bytes[6], bytes[7])?;
                Some(Self::rgba(r, g, b, a))
            }
            _ => None,
        }
    }

    /// Format as lowercase `#rrggbb` (ignoring alpha).
    #[must_use]
    pub fn to_hex_rgb(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    /// Format as CSS hex (`#rrggbb` when opaque, `#rrggbbaa` when translucent).
    #[must_use]
    pub fn to_css_hex(self) -> String {
        if self.a == 255 {
            self.to_hex_rgb()
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    /// Format as Qt/QML hex (`#rrggbb` when opaque, `#aarrggbb` when translucent).
    ///
    /// Qt Quick `color` literals place alpha first (`#AARRGGBB`), unlike CSS
    /// `#RRGGBBAA`.
    #[must_use]
    pub fn to_qt_hex(self) -> String {
        if self.a == 255 {
            self.to_hex_rgb()
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.a, self.r, self.g, self.b)
        }
    }

    /// Alpha-composite `self` (foreground) over `bg` (assumed opaque) using
    /// rounded sRGB blending.
    #[must_use]
    pub fn composite_over(self, bg: Color) -> Color {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return Color::rgb(bg.r, bg.g, bg.b);
        }
        let a = u32::from(self.a);
        let inv = 255 - a;
        let blend = |fg_c: u8, bg_c: u8| -> u8 {
            ((u32::from(fg_c) * a + u32::from(bg_c) * inv + 127) / 255) as u8
        };
        Color::rgb(
            blend(self.r, bg.r),
            blend(self.g, bg.g),
            blend(self.b, bg.b),
        )
    }

    /// Linearly interpolate between `self` (`t = 0.0`) and `other` (`t = 1.0`).
    #[must_use]
    pub fn mix(self, other: Color, t: f64) -> Color {
        let t = t.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let lerp = |a: u8, b: u8| -> u8 {
            (f64::from(a) * inv + f64::from(b) * t)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Color::rgba(
            lerp(self.r, other.r),
            lerp(self.g, other.g),
            lerp(self.b, other.b),
            lerp(self.a, other.a),
        )
    }
}

impl fmt::Display for Color {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_css_hex())
    }
}

impl Serialize for Color {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_css_hex())
    }
}

impl<'de> Deserialize<'de> for Color {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Color::from_hex(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid hex color: {s}")))
    }
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((nibble(hi)? << 4) | nibble(lo)?)
}

/// Whether a theme is primarily dark or light.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeKind {
    /// Dark background with light foreground.
    Dark,
    /// Light background with dark foreground.
    Light,
}

/// Where a theme originated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ThemeSource {
    /// Compiled-in curated theme.
    Builtin,
    /// Imported from a standalone VS Code `.json` / JSONC color theme file.
    VsCodeJson,
    /// Imported from a local VS Code `.vsix` extension archive.
    VsCodeVsix {
        /// Extension identifier (`publisher.name`), if present in `package.json`.
        extension_id: Option<String>,
        /// Extension version, if present in `package.json`.
        version: Option<String>,
    },
    /// Installed from the Open VSX registry.
    OpenVsx {
        /// Open VSX publisher namespace.
        namespace: String,
        /// Extension name within the namespace.
        name: String,
        /// Installed extension version.
        version: String,
    },
}

/// Complete semantic reverse-engineering IDE color palette.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemePalette {
    // --- Chrome & Surfaces ---
    /// Deepest workspace canvas behind panes and CFG graph.
    pub bg_canvas: Color,
    /// Primary pane background (disassembly, IR, hex, sidebars).
    pub bg_surface: Color,
    /// Elevated chrome (top bar, pane headers, dialogs, cards).
    pub bg_elevated: Color,
    /// Row or button hover background.
    pub bg_hover: Color,
    /// Active selected row / item background.
    pub bg_selection: Color,
    /// Synchronized provenance highlight across Disasm, MIR/LIR, and Hex.
    pub bg_linked_highlight: Color,
    /// Hairline pane divider and subtle borders.
    pub border_subtle: Color,
    /// Focused pane border and active card outline.
    pub border_strong: Color,
    /// Primary UI and code text.
    pub text_primary: Color,
    /// Secondary labels, breadcrumbs, and metadata.
    pub text_secondary: Color,
    /// Faint metadata, disabled text, and non-printable ASCII dots.
    pub text_muted: Color,
    /// Primary accent (active tab, focus indicator, primary buttons).
    pub accent: Color,
    /// Readable foreground on top of `accent`.
    pub accent_fg: Color,

    // --- Disassembly & IR Syntax ---
    /// Virtual addresses and file offsets.
    pub syntax_addr: Color,
    /// Raw instruction hex bytes.
    pub syntax_bytes: Color,
    /// Normal ALU / data-movement mnemonics.
    pub syntax_mnem: Color,
    /// Control-flow mnemonics (`call`, `jmp`, `jcc`, `bl`, `b.eq`).
    pub syntax_flow: Color,
    /// Exit / trap mnemonics (`ret`, `ud2`, `int3`, `brk`).
    pub syntax_ret: Color,
    /// Architectural registers and SSA values.
    pub syntax_reg: Color,
    /// Numeric immediates and constants.
    pub syntax_imm: Color,
    /// Function, symbol, and label names.
    pub syntax_sym: Color,
    /// String literals and annotations.
    pub syntax_string: Color,
    /// User and auto-generated comments.
    pub syntax_comment: Color,
    /// LIR / MIR operation mnemonics.
    pub syntax_ir_op: Color,
    /// IR value widths and types (`u64`, `i32`, `ptr`).
    pub syntax_ir_type: Color,
    /// Memory operand brackets and addressing syntax.
    pub syntax_mem: Color,

    // --- CFG Graph & Semantic Status ---
    /// Conditional taken branch edge in the CFG graph.
    pub graph_edge_true: Color,
    /// Conditional fallthrough branch edge in the CFG graph.
    pub graph_edge_false: Color,
    /// Unconditional or loop-back edge in the CFG graph.
    pub graph_edge_uncond: Color,
    /// Indirect / jump-table edge in the CFG graph.
    pub graph_edge_indirect: Color,
    /// Basic block card body background.
    pub graph_block_bg: Color,
    /// Basic block card header strip background.
    pub graph_block_header: Color,
    /// `Certain` confidence badge color.
    pub conf_certain: Color,
    /// `High` confidence badge color.
    pub conf_high: Color,
    /// `Medium` confidence badge color.
    pub conf_medium: Color,
    /// `Low` confidence / warning / RWX / rejected badge color.
    pub conf_low: Color,
    /// Neutral informational badge color.
    pub badge_info: Color,
}

/// A named Fulgurite UI theme with metadata and semantic palette.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Theme {
    /// Stable lowercase slug identifier (safe as a filename).
    pub id: String,
    /// Human-readable theme display name.
    pub name: String,
    /// Theme author or publisher.
    pub author: String,
    /// Dark or light classification.
    pub kind: ThemeKind,
    /// Where the theme came from.
    pub source: ThemeSource,
    /// Resolved semantic color palette.
    pub palette: ThemePalette,
}

/// Error returned by theme parsing, decompression, validation, or storage.
#[derive(Debug)]
pub enum ThemeError {
    /// A hex color literal could not be parsed.
    InvalidColor(String),
    /// JSONC preprocessing or JSON parsing failed.
    InvalidJsonc(String),
    /// A theme file or extension manifest was missing required fields.
    InvalidTheme(String),
    /// A `.vsix` (ZIP) archive was malformed, unsupported, or exceeded caps.
    Zip(String),
    /// A theme `"include"` chain formed a cycle.
    IncludeCycle(String),
    /// A theme `"include"` chain exceeded the maximum nesting depth.
    IncludeDepthExceeded {
        /// Maximum permitted include depth.
        max_depth: usize,
    },
    /// An Open VSX download URL failed scheme or host validation.
    InvalidUrl(String),
    /// An HTTP transport call failed.
    Http(String),
    /// A filesystem operation failed.
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// A theme identifier was empty or contained unsafe path characters.
    InvalidId(String),
}

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ThemeError::InvalidColor(s) => write!(f, "invalid hex color: {s}"),
            ThemeError::InvalidJsonc(msg) => write!(f, "invalid JSONC: {msg}"),
            ThemeError::InvalidTheme(msg) => write!(f, "invalid theme: {msg}"),
            ThemeError::Zip(msg) => write!(f, "invalid VSIX archive: {msg}"),
            ThemeError::IncludeCycle(path) => write!(f, "cyclic theme include: {path}"),
            ThemeError::IncludeDepthExceeded { max_depth } => {
                write!(f, "theme include depth exceeded limit ({max_depth})")
            }
            ThemeError::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            ThemeError::Http(msg) => write!(f, "HTTP error: {msg}"),
            ThemeError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            ThemeError::InvalidId(id) => write!(f, "invalid theme id: {id}"),
        }
    }
}

impl std::error::Error for ThemeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ThemeError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
