// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Sample files: parsing EVTX/log/JSON samples into events and checking their shape.

use std::path::Path;

use serde_json::Value as JsonValue;
use sigmacatch_core::types::Event;
use sigmacatch_output_regression::SigmahqRegression;
use uuid::Uuid;

/// Read a `.log` sample: syslog lines (plain or Sysmon-for-Linux) as the
/// syslog collectors emitted them, otherwise auditd records.
///
/// A syslog program without a service mapping took the Sigma service of its
/// source file live (`auth`, `cron`); the sample keeps it as the `info.yml`
/// provider or as the file name (`auth.log` in a correlation), so it is
/// restored from there.
pub(crate) fn parse_log_sample(raw: &[u8], data_path: &Path, provider: &str) -> Vec<Event> {
    use sigmacatch_core::syslog_reader::{FALLBACK_SERVICES, parse_syslog_lines_replay};
    let stem = data_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let fallback = [provider, stem]
        .into_iter()
        .find(|hint| FALLBACK_SERVICES.contains(hint));
    // Detection-only events: the replay never writes the sample back out.
    parse_syslog_lines_replay(raw, fallback)
        .unwrap_or_else(|| sigmacatch_core::audit_reader::parse_auditd_lines_replay(raw).0)
}

#[cfg(test)]
pub(crate) fn parse_auditd_lines(raw: &[u8]) -> (Vec<Event>, usize) {
    sigmacatch_core::audit_reader::parse_auditd_lines(raw)
}

#[cfg(test)]
pub(crate) fn parse_json_events(raw: &[u8], provider: &str) -> Vec<Event> {
    json_values_to_events(parse_json_values(raw), provider)
}

/// Append `items` to `into` and return how many there were.
pub(crate) fn extend_counted<T>(into: &mut Vec<T>, items: Vec<T>) -> usize {
    let count = items.len();
    into.extend(items);
    count
}

/// The JSON documents of a sample: one pretty-printed document or NDJSON — the
/// stream deserializer walks concatenated values without depending on line
/// boundaries. A malformed sample yields none.
#[cfg(test)]
pub(crate) fn parse_json_values(raw: &[u8]) -> Vec<JsonValue> {
    serde_json::Deserializer::from_slice(raw)
        .into_iter::<JsonValue>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

/// Provider recorded for macOS Endpoint Security events.
const MACOS_PROVIDER: &str = "sigmacatch-endpoint-security";

/// True when a JSON sample is a macOS Endpoint Security event: its declared
/// provider, the sample's own top-level `Provider`, or an already-injected
/// `product: macos`.
fn is_macos_sample(declared: &str, value: &JsonValue) -> bool {
    declared == MACOS_PROVIDER
        || value.get("Provider").and_then(JsonValue::as_str) == Some(MACOS_PROVIDER)
        || value.get("product").and_then(JsonValue::as_str) == Some("macos")
}

/// Turn JSON documents into replayable events: the document is the detection
/// view, and no raw copy is kept (the replay never writes the sample out).
pub(crate) fn json_values_to_events(values: Vec<JsonValue>, provider: &str) -> Vec<Event> {
    values
        .into_iter()
        .map(|mut value| {
            // The declared provider wins; without one, classify the document
            // by its own System section. A bare `Event` key is not a
            // Windows/Linux discriminator: winevt JSON exports and the
            // Sysmon-for-Linux tail share that wrapper, and only the provider
            // name tells them apart.
            let doc_provider = value
                .pointer("/Event/System/Provider/#attributes/Name")
                .or_else(|| value.pointer("/Event/System/Provider/Name"))
                .or_else(|| value.get("Provider"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let declared: &str = if provider.is_empty() {
                &doc_provider
            } else {
                provider
            };
            if is_macos_sample(declared, &value) {
                // The collector's detection view carries the category of its
                // EventType; the raw sample written as regression data omits
                // it, so rebuild it the way the live collector does.
                if let Some(category) = value
                    .get("EventType")
                    .and_then(JsonValue::as_str)
                    .and_then(sigmacatch_core::exchange::macos_category)
                    && let Some(map) = value.as_object_mut()
                {
                    map.insert("category".into(), JsonValue::String(category.to_string()));
                }
                return Event::new_injected(JsonValue::Null, value, Vec::new(), "macos", None);
            }
            let is_auditd = value.get("stamp").is_some() && value.get("fields").is_some();
            if matches!(declared, "Linux-Sysmon" | "sigmacatch-ebpf") {
                Event::new_injected(JsonValue::Null, value, Vec::new(), "linux", None)
            } else if declared == "auditd" || is_auditd {
                Event::new_injected(JsonValue::Null, value, Vec::new(), "linux", Some("auditd"))
            } else {
                Event::new_injected(JsonValue::Null, value, Vec::new(), "windows", None)
            }
        })
        .collect()
}

/// Header checks shared by the layout-only validator and the replay parser:
/// non-empty, exactly one trailing newline.
fn check_json_layout(raw: &[u8], path: &Path) -> Result<(), String> {
    if raw.is_empty() {
        return Err(format!("empty file: {}", path.display()));
    }
    if raw.last() != Some(&b'\n') {
        return Err(format!("missing trailing newline in {}", path.display()));
    }
    if raw.len() >= 2 && raw[raw.len() - 2] == b'\n' {
        return Err(format!("multiple trailing newlines in {}", path.display()));
    }
    Ok(())
}

/// Validate a JSON sample's layout in a streaming pass — valid JSON or NDJSON,
/// exactly one trailing newline — without retaining the parsed documents. For
/// callers that only check the file (the auxiliary `<rule_id>.json` export).
pub(crate) fn validate_json_layout(raw: &[u8], path: &Path) -> Result<(), String> {
    check_json_layout(raw, path)?;
    // Accepts both a single JSON object and NDJSON (multiple objects).
    let mut iter = serde_json::Deserializer::from_slice(raw).into_iter::<JsonValue>();
    match iter.next() {
        None => return Err(format!("empty JSON in {}", path.display())),
        Some(Err(e)) => return Err(format!("invalid JSON in {}: {e}", path.display())),
        Some(Ok(_)) => {}
    }
    for value in iter {
        if let Err(e) = value {
            return Err(format!("invalid JSON in {}: {e}", path.display()));
        }
    }
    Ok(())
}

/// Validate a JSON sample's layout — valid JSON or NDJSON, exactly one
/// trailing newline — and return its documents, in one parse: the layout check
/// and the replay share the same deserialization.
pub(crate) fn parse_json_sample(raw: &[u8], path: &Path) -> Result<Vec<JsonValue>, String> {
    check_json_layout(raw, path)?;
    let values: Vec<JsonValue> = serde_json::Deserializer::from_slice(raw)
        .into_iter::<JsonValue>()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    if values.is_empty() {
        return Err(format!("empty JSON in {}", path.display()));
    }
    Ok(values)
}

pub(crate) fn validate_json_auxiliary(
    idx: usize,
    rule_id: &Uuid,
    regression: &SigmahqRegression,
) -> Option<String> {
    let info_path = regression.get_info_path(idx)?;
    let json_path = info_path.parent()?.join(format!("{rule_id}.json"));
    if !json_path.exists() {
        return None;
    }
    validate_json_file(&json_path)
}

/// A JSON document on disk, checked the way the writer emits it: valid JSON
/// (one document or one object per line) and exactly one trailing newline.
///
/// Used for the optional `<rule_id>.json` export; JSON samples go through
/// [`parse_json_sample`], which applies the same [`check_json_layout`] rules.
pub(crate) fn validate_json_file(json_path: &Path) -> Option<String> {
    let bytes = match std::fs::read(json_path) {
        Ok(b) => b,
        Err(e) => return Some(format!("cannot read {}: {e}", json_path.display())),
    };
    validate_json_layout(&bytes, json_path).err()
}
