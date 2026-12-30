// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Shared synchronous HTTPS transport (`ureq` + `native-tls`) used strictly on
//! explicit user actions (Open VSX theme search/install and opt-in diagnostics).
//!
//! Zero network calls are ever made on startup. Every Open VSX request and
//! redirect hop is validated against [`fg_theme::openvsx::validate_download_url`],
//! and response bodies are hard-capped at `max_bytes` while streaming.

use fg_theme::ThemeError;
use fg_theme::openvsx::{HttpTransport, validate_download_url};
use std::io::Read;
use std::time::Duration;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const USER_AGENT: &str = concat!("fulgurite/", env!("CARGO_PKG_VERSION"));
const MAX_REDIRECT_HOPS: usize = 3;

/// Synchronous HTTPS client backed by OS native TLS (`native-tls`).
pub struct NativeHttpTransport {
    agent: Agent,
}

impl NativeHttpTransport {
    /// Builds an HTTPS-only agent with OS TLS and strict timeouts.
    #[must_use]
    pub fn new() -> Self {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(20)))
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(USER_AGENT)
            .build();
        Self {
            agent: config.into(),
        }
    }

    /// Validates an HTTPS diagnostics collector URL (rejects non-HTTPS, userinfo,
    /// whitespace, and control characters).
    pub fn validate_https_endpoint(url: &str) -> Result<(), String> {
        if url.is_empty()
            || url
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
        {
            return Err("endpoint URL contains forbidden characters".into());
        }
        let Some(rest) = url.strip_prefix("https://") else {
            return Err("endpoint URL must use https://".into());
        };
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("endpoint URL has an invalid authority".into());
        }
        Ok(())
    }

    /// Sends an opt-in zero-PII JSON diagnostics payload to `url`.
    pub fn post_diagnostics_json(&self, url: &str, payload: &[u8]) -> Result<(), String> {
        Self::validate_https_endpoint(url)?;
        let resp = self
            .agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(payload)
            .map_err(|e| format!("diagnostics request failed: {e}"))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(format!("diagnostics endpoint returned HTTP {status}"))
        }
    }
}

impl Default for NativeHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for NativeHttpTransport {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
        let mut current = url.to_string();
        for hop in 0..=MAX_REDIRECT_HOPS {
            validate_download_url(&current)?;
            let mut resp = self
                .agent
                .get(&current)
                .call()
                .map_err(|e| ThemeError::Http(format!("GET {current}: {e}")))?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECT_HOPS {
                    return Err(ThemeError::Http("too many redirects".into()));
                }
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| ThemeError::Http("redirect missing Location header".into()))?;
                current = loc.to_string();
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(ThemeError::Http(format!(
                    "HTTP {status} fetching {current}"
                )));
            }

            let mut buf = Vec::new();
            let mut reader = resp.body_mut().as_reader().take((max_bytes as u64) + 1);
            reader
                .read_to_end(&mut buf)
                .map_err(|e| ThemeError::Http(format!("read body: {e}")))?;
            if buf.len() > max_bytes {
                return Err(ThemeError::Http(format!(
                    "response exceeded {max_bytes}-byte limit"
                )));
            }
            return Ok(buf);
        }
        Err(ThemeError::Http("too many redirects".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation_enforces_https() {
        assert!(
            NativeHttpTransport::validate_https_endpoint("https://telemetry.example/v1").is_ok()
        );
        assert!(
            NativeHttpTransport::validate_https_endpoint("http://telemetry.example/v1").is_err()
        );
        assert!(
            NativeHttpTransport::validate_https_endpoint("https://user@telemetry.example/v1")
                .is_err()
        );
        assert!(
            NativeHttpTransport::validate_https_endpoint("https://telemetry.example/\n").is_err()
        );
    }
}
