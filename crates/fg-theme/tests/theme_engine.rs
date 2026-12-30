// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `fg-theme`.

use fg_theme::contrast::contrast_ratio;
use fg_theme::openvsx::{
    HttpTransport, OpenVsxSearchParams, build_search_url, install_from_entry,
    parse_search_response, search, validate_download_url,
};
use fg_theme::store::{ThemeRegistry, remove_user_theme, save_theme};
use fg_theme::vscode::{import_vscode_json, import_vscode_json_with_includes, import_vsix_bytes};
use fg_theme::zip::{ZipArchive, crc32, inflate_raw};
use fg_theme::{BUILTIN_COUNT, Color, ThemeError, ThemeKind, ThemeSource, builtin_themes};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

// Real zlib RFC 1951 dynamic-Huffman (BTYPE=2) raw deflate streams for a
// multi-file .vsix fixture (extension/package.json + themes/base.json + themes/child.json).
const PKG_UNCOMP: usize = 278;
const PKG_CRC: u32 = 0xc003_0640;
const PKG_DEFLATE: &[u8] = &[
    77, 142, 177, 14, 194, 32, 16, 134, 247, 62, 5, 233, 108, 105, 212, 205, 221, 81, 7, 117, 51,
    14, 215, 114, 145, 83, 74, 9, 208, 38, 166, 233, 187, 11, 20, 99, 39, 184, 239, 251, 143, 159,
    169, 96, 172, 212, 208, 97, 121, 96, 165, 131, 206, 40, 172, 44, 86, 94, 98, 64, 155, 40, 205,
    208, 40, 114, 18, 109, 76, 64, 251, 195, 130, 156, 81, 240, 57, 231, 213, 107, 90, 101, 151,
    35, 187, 253, 87, 71, 180, 142, 122, 29, 253, 150, 239, 248, 126, 161, 109, 175, 189, 165, 102,
    240, 232, 130, 153, 2, 10, 48, 21, 198, 249, 158, 102, 150, 121, 114, 10, 26, 84, 171, 146, 19,
    9, 77, 79, 233, 211, 115, 57, 51, 208, 210, 27, 82, 163, 171, 4, 216, 247, 218, 26, 240, 50,
    42, 94, 47, 61, 117, 43, 73, 9, 254, 114, 225, 115, 57, 53, 167, 243, 81, 196, 219, 252, 5,
];

const BASE_UNCOMP: usize = 848;
const BASE_CRC: u32 = 0xecfc_9191;
const BASE_DEFLATE: &[u8] = &[
    133, 145, 49, 111, 194, 48, 16, 133, 247, 252, 10, 203, 93, 35, 147, 32, 32, 161, 35, 12, 149,
    58, 180, 82, 25, 17, 195, 197, 57, 131, 149, 196, 166, 182, 83, 132, 16, 255, 189, 142, 211,
    136, 86, 5, 101, 244, 187, 119, 223, 221, 61, 79, 38, 100, 5, 22, 137, 59, 96, 131, 228, 36,
    221, 129, 188, 110, 222, 223, 214, 132, 235, 166, 65, 229, 44, 1, 85, 18, 103, 64, 214, 82,
    237, 131, 10, 54, 186, 68, 132, 80, 5, 13, 210, 103, 66, 55, 208, 28, 107, 12, 24, 26, 119, 5,
    119, 62, 134, 66, 9, 166, 234, 21, 174, 107, 109, 172, 215, 186, 70, 255, 198, 82, 58, 109, 88,
    1, 188, 218, 27, 221, 170, 178, 179, 63, 165, 73, 58, 75, 121, 232, 184, 121, 132, 54, 248,
    203, 83, 230, 152, 32, 12, 30, 43, 75, 92, 193, 63, 80, 82, 36, 152, 206, 6, 147, 208, 188,
    181, 43, 109, 74, 52, 161, 58, 19, 57, 23, 98, 168, 58, 52, 141, 84, 80, 51, 80, 86, 190, 24,
    68, 21, 76, 83, 228, 211, 12, 239, 154, 62, 176, 159, 34, 22, 139, 116, 158, 6, 203, 181, 191,
    91, 87, 168, 214, 195, 169, 219, 208, 122, 241, 75, 114, 221, 231, 241, 19, 41, 141, 189, 134,
    206, 249, 60, 67, 36, 221, 134, 127, 110, 204, 178, 124, 190, 92, 82, 114, 237, 185, 127, 32,
    91, 90, 225, 249, 228, 143, 97, 92, 43, 103, 116, 221, 209, 6, 201, 91, 12, 248, 208, 232, 110,
    116, 4, 192, 84, 100, 247, 71, 80, 191, 163, 116, 103, 214, 253, 47, 19, 173, 226, 78, 106, 53,
    186, 244, 60, 17, 144, 21, 15, 136, 95, 96, 36, 20, 53, 178, 35, 24, 79, 245, 113, 198, 100,
    208, 70, 201, 121, 129, 75, 81, 62, 32, 251, 20, 172, 3, 229, 152, 106, 27, 52, 146, 143, 210,
    132, 40, 242, 5, 127, 64, 179, 206, 248, 70, 246, 217, 106, 231, 63, 121, 20, 149, 10, 200,
    111, 168, 93, 28, 93, 163, 111,
];

const CHILD_UNCOMP: usize = 275;
const CHILD_CRC: u32 = 0xf7e9_8b3d;
const CHILD_DEFLATE: &[u8] = &[
    53, 142, 177, 14, 194, 48, 12, 68, 247, 126, 133, 21, 36, 6, 84, 181, 3, 12, 192, 8, 19, 3, 19,
    35, 98, 8, 137, 91, 2, 173, 141, 156, 20, 9, 85, 253, 119, 146, 84, 140, 231, 187, 243, 187,
    177, 0, 168, 87, 112, 162, 7, 138, 11, 30, 26, 225, 30, 238, 218, 35, 104, 178, 192, 31, 20,
    113, 22, 227, 125, 32, 19, 28, 19, 44, 65, 27, 131, 20, 96, 85, 199, 170, 34, 221, 163, 218,
    131, 186, 232, 254, 221, 33, 156, 157, 37, 215, 62, 130, 42, 147, 233, 200, 116, 131, 205, 126,
    85, 167, 167, 213, 211, 51, 205, 158, 225, 142, 197, 71, 107, 140, 42, 234, 134, 205, 224, 15,
    44, 22, 37, 229, 23, 235, 237, 221, 54, 219, 156, 157, 114, 33, 240, 11, 233, 248, 111, 93,
    115, 107, 4, 229, 13, 191, 51, 33, 110, 114, 225, 91, 165, 65, 213, 127, 173, 42, 99, 0, 67,
    112, 212, 102, 84, 194, 8, 182, 194, 3, 217, 153, 178, 177, 235, 221, 78, 193, 52, 67, 110,
    101, 49, 21, 63,
];

// Real zlib fixed-Huffman (BTYPE=1) raw deflate for "hello fulgurite theme engine!"
const FIXED_DEFLATE: &[u8] = &[
    203, 72, 205, 201, 201, 87, 72, 43, 205, 73, 47, 45, 202, 44, 73, 85, 40, 201, 72, 205, 77, 85,
    72, 205, 75, 207, 204, 75, 85, 4, 0,
];

// Real zlib dynamic-Huffman RLE zip-bomb: 34 bytes -> 16,384 bytes of 'A'
const BOMB_DEFLATE: &[u8] = &[
    237, 193, 49, 1, 0, 0, 0, 194, 160, 108, 235, 95, 202, 24, 62, 64, 1, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 111, 3,
];

struct ZipSpec<'a> {
    name: &'a str,
    method: u16,
    payload: &'a [u8],
    uncompressed_size: usize,
    crc: u32,
    streaming_data_descriptor: bool,
}

fn build_zip(entries: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for e in entries {
        let lfh_off = out.len() as u32;
        let flags: u16 = if e.streaming_data_descriptor {
            0x0008
        } else {
            0
        };
        let lfh_crc = if e.streaming_data_descriptor {
            0
        } else {
            e.crc
        };
        let lfh_comp = if e.streaming_data_descriptor {
            0
        } else {
            e.payload.len() as u32
        };
        let lfh_uncomp = if e.streaming_data_descriptor {
            0
        } else {
            e.uncompressed_size as u32
        };

        // Local File Header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        out.extend_from_slice(&lfh_crc.to_le_bytes());
        out.extend_from_slice(&lfh_comp.to_le_bytes());
        out.extend_from_slice(&lfh_uncomp.to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(e.payload);
        if e.streaming_data_descriptor {
            out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
            out.extend_from_slice(&e.crc.to_le_bytes());
            out.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.uncompressed_size as u32).to_le_bytes());
        }

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&e.method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&e.crc.to_le_bytes());
        cd.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(e.uncompressed_size as u32).to_le_bytes());
        cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_off.to_le_bytes());
        cd.extend_from_slice(e.name.as_bytes());
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sample_vsix_bytes() -> Vec<u8> {
    build_zip(&[
        ZipSpec {
            name: "extension/package.json",
            method: 8,
            payload: PKG_DEFLATE,
            uncompressed_size: PKG_UNCOMP,
            crc: PKG_CRC,
            streaming_data_descriptor: true,
        },
        ZipSpec {
            name: "extension/themes/base.json",
            method: 8,
            payload: BASE_DEFLATE,
            uncompressed_size: BASE_UNCOMP,
            crc: BASE_CRC,
            streaming_data_descriptor: false,
        },
        ZipSpec {
            name: "extension/themes/child.json",
            method: 8,
            payload: CHILD_DEFLATE,
            uncompressed_size: CHILD_UNCOMP,
            crc: CHILD_CRC,
            streaming_data_descriptor: true,
        },
    ])
}

#[test]
fn color_hex_css_vs_qt_format() {
    let translucent = Color::from_hex("#3b82f680").unwrap();
    assert_eq!(translucent, Color::rgba(0x3b, 0x82, 0xf6, 0x80));
    assert_eq!(translucent.to_css_hex(), "#3b82f680");
    assert_eq!(translucent.to_qt_hex(), "#803b82f6");

    let short = Color::from_hex("#0f8a").unwrap();
    assert_eq!(short, Color::rgba(0x00, 0xff, 0x88, 0xaa));

    let opaque = Color::from_hex("11151d").unwrap();
    assert_eq!(opaque.to_css_hex(), "#11151d");
    assert_eq!(opaque.to_qt_hex(), "#11151d");
}

#[test]
fn inflate_fixed_dynamic_rle_and_zip_bomb_cap() {
    let fixed = inflate_raw(FIXED_DEFLATE, 1024).unwrap();
    assert_eq!(fixed, b"hello fulgurite theme engine!");

    // Full 16 KiB RLE decode works when allowed...
    let expanded = inflate_raw(BOMB_DEFLATE, 16_384).unwrap();
    assert_eq!(expanded.len(), 16_384);
    assert!(expanded.iter().all(|&b| b == b'A'));

    // ...and aborts cleanly when cap is smaller than output.
    assert!(inflate_raw(BOMB_DEFLATE, 4096).is_err());
}

#[test]
fn zip_rejects_crc_mismatch_and_path_traversal() {
    let payload = b"hello";
    let bad_crc_zip = build_zip(&[ZipSpec {
        name: "extension/a.txt",
        method: 0,
        payload,
        uncompressed_size: payload.len(),
        crc: crc32(payload) ^ 1,
        streaming_data_descriptor: false,
    }]);
    let arc = ZipArchive::parse(&bad_crc_zip).unwrap();
    assert!(arc.read_entry("extension/a.txt", 1024).is_err());

    let evil_zip = build_zip(&[ZipSpec {
        name: "../escape.json",
        method: 0,
        payload,
        uncompressed_size: payload.len(),
        crc: crc32(payload),
        streaming_data_descriptor: false,
    }]);
    assert!(ZipArchive::parse(&evil_zip).is_err());
}

#[test]
fn import_vsix_with_deflate_data_descriptors_and_include_inheritance() {
    let vsix = sample_vsix_bytes();
    let themes = import_vsix_bytes(&vsix).unwrap();
    assert_eq!(themes.len(), 1);
    let t = &themes[0];
    assert_eq!(t.id, "vscode-acme-sample-re-theme-sample-midnight");
    assert_eq!(t.name, "Sample Midnight");
    assert_eq!(t.author, "acme");
    assert_eq!(t.kind, ThemeKind::Dark);
    assert_eq!(
        t.source,
        ThemeSource::VsCodeVsix {
            extension_id: Some("acme.sample-re-theme".into()),
            version: Some("1.2.3".into()),
        }
    );
    // Inherited surface from base.json, overridden accent & sym from child.json.
    assert_eq!(t.palette.bg_surface, Color::from_hex("#10141c").unwrap());
    assert_eq!(t.palette.accent, Color::from_hex("#38bdf8").unwrap());
    assert_eq!(t.palette.syntax_sym, Color::from_hex("#34d399").unwrap());
    assert_eq!(t.palette.syntax_reg, Color::from_hex("#8be9fd").unwrap());
    assert_eq!(t.palette.syntax_imm, Color::from_hex("#ffb86c").unwrap());
}

#[test]
fn include_cycle_and_depth_limit_are_rejected() {
    let a = r#"{ "include": "b.json", "colors": {} }"#;
    let b = r#"{ "include": "a.json", "colors": {} }"#;
    let err = import_vscode_json_with_includes(a, "Cyclic", None, |inc| match inc {
        "b.json" => Ok(b.into()),
        "a.json" => Ok(a.into()),
        other => Err(ThemeError::InvalidTheme(other.into())),
    })
    .unwrap_err();
    assert!(matches!(err, ThemeError::IncludeCycle(_)));

    let deep =
        import_vscode_json_with_includes(r#"{ "include": "next-1" }"#, "Deep", None, |inc| {
            let n: usize = inc.strip_prefix("next-").unwrap().parse().unwrap();
            Ok(format!(r#"{{ "include": "next-{}" }}"#, n + 1))
        })
        .unwrap_err();
    assert!(matches!(deep, ThemeError::IncludeDepthExceeded { .. }));
}

#[test]
fn contrast_guard_repairs_unreadable_vscode_theme() {
    let hostile = r##"{
        "name": "Black On Black",
        "type": "dark",
        "colors": {
            "editor.background": "#121212",
            "editor.foreground": "#151515",
            "button.background": "#222222",
            "button.foreground": "#242424"
        },
        "tokenColors": [
            { "scope": "keyword.control", "settings": { "foreground": "#181818" } },
            { "scope": "entity.name.function", "settings": { "foreground": "#162016" } }
        ]
    }"##;
    let theme = import_vscode_json(hostile, "Broken").unwrap();
    let p = &theme.palette;
    assert!(contrast_ratio(p.text_primary, p.bg_surface) >= 4.5);
    assert!(contrast_ratio(p.accent_fg, p.accent) >= 4.5);
    assert!(contrast_ratio(p.syntax_flow, p.bg_surface) >= 4.5);
    assert!(contrast_ratio(p.syntax_sym, p.bg_surface) >= 4.5);
}

struct MockTransport {
    responses: BTreeMap<String, Vec<u8>>,
}

impl HttpTransport for MockTransport {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
        let bytes = self
            .responses
            .get(url)
            .ok_or_else(|| ThemeError::Http(format!("unexpected URL: {url}")))?;
        if bytes.len() > max_bytes {
            return Err(ThemeError::Http("response exceeds limit".into()));
        }
        Ok(bytes.clone())
    }
}

fn temp_themes_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fg-theme-test-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn openvsx_search_install_and_registry_persistence_roundtrip() {
    let params = OpenVsxSearchParams {
        query: "sample midnight".into(),
        size: 10,
        offset: 0,
    };
    let search_url = build_search_url(&params);
    let download_url =
        "https://open-vsx.org/api/acme/sample-re-theme/1.2.3/file/acme.sample-re-theme-1.2.3.vsix";
    assert!(validate_download_url(download_url).is_ok());

    let search_json = format!(
        r#"{{
            "offset": 0,
            "totalSize": 2,
            "extensions": [
                {{
                    "namespace": "acme",
                    "name": "sample-re-theme",
                    "displayName": "Sample RE Theme",
                    "version": "1.2.3",
                    "description": "Precision dark theme",
                    "downloadCount": 42000,
                    "files": {{
                        "download": "{download_url}",
                        "icon": "https://open-vsx.org/api/acme/sample-re-theme/1.2.3/file/icon.png"
                    }},
                    "repository": "https://github.com/acme/sample-re-theme"
                }},
                {{
                    "namespace": "evil",
                    "name": "bad-host",
                    "version": "0.1.0",
                    "files": {{
                        "download": "http://127.0.0.1/evil.vsix"
                    }}
                }}
            ]
        }}"#
    );

    let parsed = parse_search_response(search_json.as_bytes()).unwrap();
    // Unsafe non-HTTPS / IP entry is filtered out automatically.
    assert_eq!(parsed.extensions.len(), 1);
    assert_eq!(parsed.extensions[0].display_name, "Sample RE Theme");

    let mut responses = BTreeMap::new();
    responses.insert(search_url, search_json.into_bytes());
    responses.insert(download_url.to_string(), sample_vsix_bytes());
    let transport = MockTransport { responses };

    let dir = temp_themes_dir("openvsx");
    let results = search(&transport, &params).unwrap();
    let installed = install_from_entry(&transport, &results.extensions[0], &dir).unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(
        installed[0].source,
        ThemeSource::OpenVsx {
            namespace: "acme".into(),
            name: "sample-re-theme".into(),
            version: "1.2.3".into(),
        }
    );

    let reg = ThemeRegistry::load_dir(&dir).unwrap();
    assert_eq!(reg.list().len(), BUILTIN_COUNT + 1);
    assert!(reg.get(&installed[0].id).is_some());
    assert_eq!(builtin_themes().len(), BUILTIN_COUNT);

    // Save + remove user theme roundtrip.
    let mut custom = installed[0].clone();
    custom.id = "custom-test-theme".into();
    save_theme(&dir, &custom).unwrap();
    assert!(remove_user_theme(&dir, "custom-test-theme").unwrap());
    assert!(!remove_user_theme(&dir, "custom-test-theme").unwrap());
    assert!(remove_user_theme(&dir, "../escape").is_err());

    let _ = fs::remove_dir_all(&dir);
}
