// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Open VSX registry protocol helpers, download URL allowlist validation, and
//! transport-agnostic search/install orchestration.
//!
//! This module performs zero network I/O on its own; callers supply an
//! [`HttpTransport`] implementation (for example, in the GUI shell) only when
//! the user explicitly searches or installs a theme.

use crate::store::save_theme;
use crate::vscode::import_vsix_bytes;
use crate::zip::MAX_ARCHIVE_BYTES;
use crate::{Theme, ThemeError, ThemeSource};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Maximum JSON search response size accepted from Open VSX (2 MiB).
pub const MAX_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const ALLOWED_EXACT_HOSTS: &[&str] = &[
    "open-vsx.org",
    "openvsxorg.blob.core.windows.net",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Query parameters for searching themes on Open VSX.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenVsxSearchParams {
    /// Free-text search query (empty string returns top popular themes).
    pub query: String,
    /// Number of results per page (clamped to `1..=50`).
    pub size: u32,
    /// Zero-based pagination offset.
    pub offset: u32,
}

impl Default for OpenVsxSearchParams {
    fn default() -> Self {
        Self {
            query: String::new(),
            size: 24,
            offset: 0,
        }
    }
}

/// One theme extension entry returned by Open VSX `/api/-/search`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVsxEntry {
    /// Publisher namespace (e.g. `"catppuccin"`).
    pub namespace: String,
    /// Extension slug (e.g. `"catppuccin-vsc"`).
    pub name: String,
    /// Human-readable display title.
    pub display_name: String,
    /// Extension version string.
    pub version: String,
    /// Short description.
    pub description: String,
    /// Cumulative download count on Open VSX.
    pub download_count: u64,
    /// Optional icon URL.
    pub icon_url: Option<String>,
    /// Validated HTTPS `.vsix` download URL.
    pub download_url: String,
    /// Optional source repository URL.
    pub repository_url: Option<String>,
}

/// Parsed page of Open VSX theme search results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVsxSearchResult {
    /// Zero-based offset returned by the API.
    pub offset: u64,
    /// Total matching extensions reported by the API.
    pub total_size: u64,
    /// Validated extension entries in this page.
    pub extensions: Vec<OpenVsxEntry>,
}

/// Minimal synchronous HTTP GET abstraction implemented by the GUI shell.
pub trait HttpTransport {
    /// Fetch `url` over HTTPS and return up to `max_bytes` of response body.
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ThemeError>;
}

/// Build the Open VSX theme search API URL with RFC 3986 percent-encoding.
#[must_use]
pub fn build_search_url(params: &OpenVsxSearchParams) -> String {
    let size = params.size.clamp(1, 50);
    let mut url = format!(
        "https://open-vsx.org/api/-/search?category=Themes&sortBy=downloadCount&sortOrder=desc&size={size}&offset={}",
        params.offset
    );
    let trimmed = params.query.trim();
    if !trimmed.is_empty() {
        url.push_str("&query=");
        url.push_str(&percent_encode(trimmed));
    }
    url
}

/// Validate that `url` is a safe HTTPS URL on an allowed Open VSX download host.
///
/// Rejects `http://`, `file://`, userinfo (`@`), control characters, whitespace,
/// fragments, backslashes, non-443 ports, IP literals, and non-allowlisted hosts.
pub fn validate_download_url(url: &str) -> Result<(), ThemeError> {
    if url.is_empty()
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\' || b == b'#')
    {
        return Err(ThemeError::InvalidUrl(
            "URL contains forbidden control, whitespace, or fragment characters".into(),
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(ThemeError::InvalidUrl("URL must use https://".into()));
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(ThemeError::InvalidUrl("URL missing host".into()));
    }
    if authority.contains('@') {
        return Err(ThemeError::InvalidUrl(
            "URL userinfo (@) is forbidden".into(),
        ));
    }
    if authority.starts_with('[') || authority.contains(']') {
        return Err(ThemeError::InvalidUrl(
            "IPv6 literal hosts are forbidden".into(),
        ));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port
        && p != "443"
    {
        return Err(ThemeError::InvalidUrl(format!(
            "non-443 port '{p}' is forbidden"
        )));
    }

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(ThemeError::InvalidUrl("empty host".into()));
    }
    // Reject IPv4 literals.
    if host_lower
        .split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ThemeError::InvalidUrl(
            "IP literal hosts are forbidden".into(),
        ));
    }

    let allowed =
        ALLOWED_EXACT_HOSTS.contains(&host_lower.as_str()) || host_lower.ends_with(".open-vsx.org");
    if !allowed {
        return Err(ThemeError::InvalidUrl(format!(
            "host '{host_lower}' is not in the Open VSX allowlist"
        )));
    }
    Ok(())
}

/// Parse an Open VSX `/api/-/search` JSON response body.
pub fn parse_search_response(bytes: &[u8]) -> Result<OpenVsxSearchResult, ThemeError> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| ThemeError::InvalidJsonc(format!("Open VSX response: {e}")))?;
    let obj = val.as_object().ok_or_else(|| {
        ThemeError::InvalidTheme("Open VSX response root must be an object".into())
    })?;

    let offset = obj.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let total_size = obj.get("totalSize").and_then(Value::as_u64).unwrap_or(0);
    let arr = obj
        .get("extensions")
        .and_then(Value::as_array)
        .ok_or_else(|| ThemeError::InvalidTheme("Open VSX response missing 'extensions'".into()))?;

    let mut extensions = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(namespace) = item.get("namespace").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(version) = item.get("version").and_then(Value::as_str) else {
            continue;
        };
        let Some(download_url) = item
            .get("files")
            .and_then(|f| f.get("download"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if validate_download_url(download_url).is_err() {
            continue;
        }
        let display_name = item
            .get("displayName")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(name)
            .to_string();
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let download_count = item
            .get("downloadCount")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let icon_url = item
            .get("files")
            .and_then(|f| f.get("icon"))
            .and_then(Value::as_str)
            .filter(|u| validate_download_url(u).is_ok())
            .map(ToString::to_string);
        let repository_url = item
            .get("repository")
            .and_then(Value::as_str)
            .filter(|u| u.starts_with("https://"))
            .map(ToString::to_string);

        extensions.push(OpenVsxEntry {
            namespace: namespace.to_string(),
            name: name.to_string(),
            display_name,
            version: version.to_string(),
            description,
            download_count,
            icon_url,
            download_url: download_url.to_string(),
            repository_url,
        });
    }

    Ok(OpenVsxSearchResult {
        offset,
        total_size,
        extensions,
    })
}

/// Query Open VSX using `transport` and parse the search results.
pub fn search(
    transport: &dyn HttpTransport,
    params: &OpenVsxSearchParams,
) -> Result<OpenVsxSearchResult, ThemeError> {
    let url = build_search_url(params);
    validate_download_url(&url)?;
    let bytes = transport.get_bytes(&url, MAX_SEARCH_RESPONSE_BYTES)?;
    parse_search_response(&bytes)
}

/// Download a `.vsix` from `entry.download_url`, unpack all themes, stamp
/// [`ThemeSource::OpenVsx`], and persist them atomically into `themes_dir`.
pub fn install_from_entry(
    transport: &dyn HttpTransport,
    entry: &OpenVsxEntry,
    themes_dir: &Path,
) -> Result<Vec<Theme>, ThemeError> {
    validate_download_url(&entry.download_url)?;
    let vsix_bytes = transport.get_bytes(&entry.download_url, MAX_ARCHIVE_BYTES)?;
    let mut themes = import_vsix_bytes(&vsix_bytes)?;
    for theme in &mut themes {
        theme.source = ThemeSource::OpenVsx {
            namespace: entry.namespace.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
        };
        save_theme(themes_dir, theme)?;
    }
    Ok(themes)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_url_percent_encodes_query() {
        let url = build_search_url(&OpenVsxSearchParams {
            query: "catppuccin mocha & latte".into(),
            size: 100,
            offset: 10,
        });
        assert!(url.starts_with("https://open-vsx.org/api/-/search?"));
        assert!(url.contains("size=50&offset=10"));
        assert!(url.ends_with("&query=catppuccin%20mocha%20%26%20latte"));
    }

    #[test]
    fn download_url_allowlist_blocks_ssrf_and_http() {
        assert!(
            validate_download_url(
                "https://open-vsx.org/api/Catppuccin/catppuccin-vsc/3.15.0/file/Catppuccin.vsix"
            )
            .is_ok()
        );
        assert!(
            validate_download_url("https://openvsxorg.blob.core.windows.net/assets/theme.vsix")
                .is_ok()
        );
        assert!(validate_download_url("http://open-vsx.org/api/x.vsix").is_err());
        assert!(validate_download_url("file:///etc/passwd").is_err());
        assert!(validate_download_url("https://open-vsx.org@evil.example/x.vsix").is_err());
        assert!(validate_download_url("https://127.0.0.1/x.vsix").is_err());
        assert!(validate_download_url("https://open-vsx.org:8443/x.vsix").is_err());
        assert!(validate_download_url("https://evil.example/x.vsix").is_err());
    }
}
