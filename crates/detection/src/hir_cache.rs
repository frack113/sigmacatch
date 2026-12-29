// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Versioned on-disk cache of the compiled rule set (HIR blob).

use crate::pipelines::{
    GENERIC_NETWORK_PIPELINE, LNX_FIELD_PIPELINE, LNX_LOGSOURCE_PIPELINE, PLACEHOLDER_PIPELINE,
    WIN_FIELD_PIPELINE, WIN_LOGSOURCE_PIPELINE,
};
use sha1::{Digest, Sha1};
use sigmacatch_core::rule::RuleProvider;
use sigmacatch_sysmon_format::to_hex;
use std::collections::HashMap;
use std::path::Path;

/// Version tag of the HIR cache file format. Bump whenever the cache key
/// derivation or the on-disk layout changes.
const HIR_CACHE_VERSION: &str = "sigmacatch-hir-cache-v4";

/// Derive the cache key for a rule set.
///
/// Versioned tag + the crate version (a new release invalidates the cache) +
/// the six embedded pipelines (their content feeds the lowered HIR stored in
/// the blob) + the placeholder variables (they are substituted into the rules
/// before lowering) + the rule-set fingerprint.
/// rsigma-eval additionally rejects blobs whose schema version differs from
/// the current build (`decode_rules`), so a toolchain upgrade invalidates the
/// cache even if this key would still match.
pub(crate) fn hir_cache_key(
    rules: &dyn RuleProvider,
    placeholders: &HashMap<String, Vec<String>>,
) -> String {
    let mut hasher = Sha1::new();
    hasher.update(HIR_CACHE_VERSION.as_bytes());
    hasher.update(b"\n");
    // The lowering code lives in this crate: a new release invalidates the cache.
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\n");
    hasher.update(PLACEHOLDER_PIPELINE.as_bytes());
    hasher.update(WIN_LOGSOURCE_PIPELINE.as_bytes());
    hasher.update(WIN_FIELD_PIPELINE.as_bytes());
    hasher.update(LNX_LOGSOURCE_PIPELINE.as_bytes());
    hasher.update(LNX_FIELD_PIPELINE.as_bytes());
    hasher.update(GENERIC_NETWORK_PIPELINE.as_bytes());
    hasher.update(b"\n");
    hasher.update(rules.fingerprint().as_bytes());
    // Sorted keys and length-prefixed strings so the encoding is unambiguous
    // and independent of HashMap iteration order.
    let mut entries: Vec<(&String, &Vec<String>)> = placeholders.iter().collect();
    entries.sort_by_key(|(name, _)| *name);
    hasher.update((entries.len() as u64).to_le_bytes());
    for (name, values) in entries {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((values.len() as u64).to_le_bytes());
        for value in values {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
    }
    to_hex(&hasher.finalize())
}

/// Read a versioned HIR cache file: `key\n` + blob. Returns the blob when the
/// file exists and its first line matches `key`, `None` otherwise.
pub(crate) fn read_hir_cache(path: &Path, key: &str) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    let newline = bytes.iter().position(|&b| b == b'\n')?;
    if &bytes[..newline] != key.as_bytes() {
        tracing::info!(
            "HIR cache {} key mismatch (cached {}, expected {}) — recompiling",
            path.display(),
            std::str::from_utf8(&bytes[..newline]).unwrap_or("<non-utf8>"),
            key
        );
        return None;
    }
    Some(bytes[newline + 1..].to_vec())
}

/// Write a versioned HIR cache file (`key\n` + blob), warning on failure.
pub(crate) fn write_hir_cache(path: &Path, key: &str, blob: &[u8]) {
    let mut data = Vec::with_capacity(key.len() + 1 + blob.len());
    data.extend_from_slice(key.as_bytes());
    data.push(b'\n');
    data.extend_from_slice(blob);
    if let Err(e) = std::fs::write(path, &data) {
        tracing::warn!("Failed to write HIR cache to {}: {}", path.display(), e);
    }
}
