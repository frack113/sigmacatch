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
    use sigmacatch_core::syslog_reader::{FALLBACK_SERVICES, parse_syslog_lines};
    let stem = data_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let fallback = [provider, stem]
        .into_iter()
        .find(|hint| FALLBACK_SERVICES.contains(hint));
    parse_syslog_lines(raw, fallback).unwrap_or_else(|| parse_auditd_lines(raw).0)
}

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
pub(crate) fn parse_json_values(raw: &[u8]) -> Vec<JsonValue> {
    serde_json::Deserializer::from_slice(raw)
        .into_iter::<JsonValue>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

/// Turn JSON documents into replayable events.
pub(crate) fn json_values_to_events(values: Vec<JsonValue>, provider: &str) -> Vec<Event> {
    values
        .into_iter()
        .map(|value| {
            let raw_bytes = serde_json::to_vec(&value).unwrap_or_default();
            // The declared provider wins; without one, classify the document
            // by its own System section. A bare `Event` key is not a
            // Windows/Linux discriminator: winevt JSON exports and the
            // Sysmon-for-Linux tail share that wrapper, and only the provider
            // name tells them apart.
            let doc_provider = value
                .pointer("/Event/System/Provider/#attributes/Name")
                .or_else(|| value.pointer("/Event/System/Provider/Name"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let declared: &str = if provider.is_empty() {
                &doc_provider
            } else {
                provider
            };
            let is_auditd = value.get("stamp").is_some() && value.get("fields").is_some();
            let mut event = Event::new(value.clone(), value, raw_bytes);
            if matches!(declared, "Linux-Sysmon" | "sigmacatch-ebpf") {
                event.inject_logsource_fields_for("linux", None);
            } else if declared == "auditd" || is_auditd {
                event.inject_logsource_fields_for("linux", Some("auditd"));
            } else {
                event.inject_logsource_fields();
            }
            event
        })
        .collect()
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
/// Shared by the optional `<rule_id>.json` export and by a sample whose own
/// `type` is JSON, so a JSON data file named anything is held to the same layout
/// as the auxiliary export.
pub(crate) fn validate_json_file(json_path: &Path) -> Option<String> {
    let bytes = match std::fs::read(json_path) {
        Ok(b) => b,
        Err(e) => return Some(format!("cannot read {}: {e}", json_path.display())),
    };
    if bytes.is_empty() {
        return Some(format!("empty file: {}", json_path.display()));
    }
    if bytes.last() != Some(&b'\n') {
        return Some(format!(
            "missing trailing newline in {}",
            json_path.display()
        ));
    }
    if bytes.len() >= 2 && bytes[bytes.len() - 2] == b'\n' {
        return Some(format!(
            "multiple trailing newlines in {}",
            json_path.display()
        ));
    }
    // Accepts both a single JSON object and NDJSON (multiple objects).
    let mut iter = serde_json::Deserializer::from_slice(&bytes).into_iter::<serde_json::Value>();
    match iter.next() {
        None => return Some(format!("empty JSON in {}", json_path.display())),
        Some(Err(e)) => return Some(format!("invalid JSON in {}: {e}", json_path.display())),
        Some(Ok(_)) => {}
    }
    for value in iter {
        if let Err(e) = value {
            return Some(format!("invalid JSON in {}: {e}", json_path.display()));
        }
    }
    None
}
