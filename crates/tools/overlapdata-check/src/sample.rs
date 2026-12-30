// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Regression sample loading: events (EVTX/log/JSON) or raw JSON documents.

use std::path::Path;

use serde_json::Value as JsonValue;
use sigma_regression::InfoYml;
use sigma_regression::logtype::LogType;
use sigmacatch_core::regression::resolve_declared_path;
use sigmacatch_core::types::Event;

/// Paths and text of a raw-JSON test case's declared pipelines and filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RawTransforms {
    /// `(declared path, file content)` pairs.
    pub(crate) pipelines: Vec<(String, String)>,
    /// `(declared path, file content)` pairs.
    pub(crate) filters: Vec<(String, String)>,
}

/// The documents of one or more raw-JSON test cases sharing the same
/// transforms.
#[derive(Debug)]
pub(crate) struct RawGroup {
    pub(crate) documents: Vec<JsonValue>,
    pub(crate) transforms: RawTransforms,
}

/// A raw-JSON sample: documents grouped by the transforms they replay with.
/// One entry can carry two JSON cases with different pipelines (each case's
/// `pipelines` override the root-level fallback), so the groups stay separate.
#[derive(Debug)]
pub(crate) struct RawDocuments {
    pub(crate) groups: Vec<RawGroup>,
}

impl RawDocuments {
    /// Number of documents across every group.
    pub(crate) fn len(&self) -> usize {
        self.groups.iter().map(|group| group.documents.len()).sum()
    }
}

/// A loaded sample, capped at `--max-events` events overall.
///
/// An entry may carry both an event sample (EVTX, log, JSON without
/// transforms) and a raw-JSON sample (a `type: json` case with pipelines or
/// filters): each part is replayed its own way and the hits are merged.
#[derive(Debug)]
pub(crate) struct Sample {
    /// Events (and documents) present before the cap truncated them.
    pub(crate) total_events: usize,
    /// Events replayed through the detection engine.
    pub(crate) events: Vec<Event>,
    /// Raw JSON documents replayed with the declared pipelines and filters.
    pub(crate) raw: Option<RawDocuments>,
}

/// Load every test case of `info` into one replayable sample.
pub(crate) fn load_entry(
    info_path: &Path,
    info: &InfoYml,
    max_events: usize,
) -> Result<Sample, String> {
    if info.test_cases.is_empty() {
        return Err("entry declares no test cases".to_string());
    }
    let info_dir = info_path
        .parent()
        .ok_or_else(|| "info.yml has no parent directory".to_string())?;
    let fallback = entry_logtype(info, info_dir);

    let mut events: Vec<Event> = Vec::new();
    let mut groups: Vec<RawGroup> = Vec::new();

    for case in &info.test_cases {
        let declares_raw = !case
            .pipelines
            .as_deref()
            .unwrap_or(&info.pipelines)
            .is_empty()
            || case.filters.as_deref().is_some_and(|f| !f.is_empty());
        for declared in case.path.paths() {
            let data = resolve_declared_path(info_dir, declared)
                .ok_or_else(|| format!("sample not found: {declared}"))?;
            let logtype = resolve_case_logtype(&case.test_type, &data, fallback);
            let raw =
                std::fs::read(&data).map_err(|e| format!("cannot read {}: {e}", data.display()))?;
            match logtype {
                LogType::Evtx => {
                    let parsed = sigmacatch_core::evtx_reader::parse_evtx_bytes_replay(&raw)
                        .map_err(|e| format!("EVTX parse error in {}: {e}", data.display()))?;
                    events.extend(parsed);
                }
                LogType::Log => events.extend(parse_log_sample(&raw, &data, &case.provider)),
                LogType::Json if declares_raw => {
                    let case_transforms = load_transforms(info, case, info_dir)?;
                    let documents = parse_json_values(&raw);
                    match groups
                        .iter_mut()
                        .find(|group| group.transforms == case_transforms)
                    {
                        Some(group) => group.documents.extend(documents),
                        None => groups.push(RawGroup {
                            documents,
                            transforms: case_transforms,
                        }),
                    }
                }
                LogType::Json => events.extend(json_values_to_events(
                    parse_json_values(&raw),
                    &case.provider,
                )),
                LogType::Raw => {
                    return Err(format!("sample type 'raw' is not replayable: {declared}"));
                }
            }
        }
    }

    let raw_documents: usize = groups.iter().map(|group| group.documents.len()).sum();
    if raw_documents == 0 && events.is_empty() {
        return Err("no events produced from the declared sample(s)".to_string());
    }

    let total_events = events.len() + raw_documents;
    events.truncate(max_events);
    let mut remaining = max_events.saturating_sub(events.len());
    groups.retain_mut(|group| {
        group.documents.truncate(remaining);
        remaining = remaining.saturating_sub(group.documents.len());
        !group.documents.is_empty()
    });
    let raw = (!groups.is_empty()).then_some(RawDocuments { groups });
    Ok(Sample {
        total_events,
        events,
        raw,
    })
}

/// The format an entry falls back to when a case's `type` is unknown and its
/// data file has no known extension.
fn entry_logtype(info: &InfoYml, info_dir: &Path) -> LogType {
    info.test_cases
        .iter()
        .find_map(|case| LogType::from_declared(&case.test_type))
        .or_else(|| {
            info.test_cases.iter().find_map(|case| {
                let declared = case.path.first()?;
                let data = resolve_declared_path(info_dir, declared)?;
                let ext = data.extension()?.to_str()?;
                LogType::from_declared(ext)
            })
        })
        .unwrap_or(LogType::Json)
}

/// Format of one test case: its `type` when the spelling is known, else what
/// the sample's own extension implies, else the entry fallback.
fn resolve_case_logtype(declared: &str, path: &Path, fallback: LogType) -> LogType {
    let from_file = path
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(LogType::from_declared);
    match declared {
        "ndjson" | "jsonl" => from_file.unwrap_or(LogType::Json),
        other => LogType::from_declared(other)
            .or(from_file)
            .unwrap_or(fallback),
    }
}

/// Read the pipelines and filters a raw-JSON case declares.
fn load_transforms(
    info: &InfoYml,
    case: &sigma_regression::info::TestCase,
    info_dir: &Path,
) -> Result<RawTransforms, String> {
    let read = |kind: &str, declared: &String| -> Result<(String, String), String> {
        let path = resolve_declared_path(info_dir, declared)
            .ok_or_else(|| format!("{kind} not found: {declared}"))?;
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {kind} {declared}: {e}"))?;
        Ok((declared.clone(), text))
    };
    let pipelines = case
        .pipelines
        .as_deref()
        .unwrap_or(&info.pipelines)
        .iter()
        .map(|p| read("pipeline", p))
        .collect::<Result<Vec<_>, _>>()?;
    let filters = case
        .filters
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|f| read("filter", f))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RawTransforms { pipelines, filters })
}

/// Read a `.log` sample: syslog lines or auditd records, as the
/// `regressiondata-check` replay does. Detection-only events: the replay never
/// writes the sample back out.
fn parse_log_sample(raw: &[u8], data_path: &Path, provider: &str) -> Vec<Event> {
    use sigmacatch_core::syslog_reader::{FALLBACK_SERVICES, parse_syslog_lines_replay};
    let stem = data_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let fallback = [provider, stem]
        .into_iter()
        .find(|hint| FALLBACK_SERVICES.contains(hint));
    parse_syslog_lines_replay(raw, fallback)
        .unwrap_or_else(|| sigmacatch_core::audit_reader::parse_auditd_lines_replay(raw).0)
}

/// The JSON documents of a sample: one document or NDJSON, walked by the
/// stream deserializer. A malformed sample yields none.
fn parse_json_values(raw: &[u8]) -> Vec<JsonValue> {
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

/// Turn JSON documents into replay events, injecting the logsource fields the
/// way the collectors do. Detection view only: no raw copy is retained.
fn json_values_to_events(values: Vec<JsonValue>, provider: &str) -> Vec<Event> {
    values
        .into_iter()
        .map(|mut value| {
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
