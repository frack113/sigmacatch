// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Data model exchanged between the autonomous blocks of sigmacatch:
//!
//! - input → detection engine: [`Event`], [`Product`], logsource injection.
//! - detection engine → output: [`Alert`], [`RegressionHeader`].
//!
//! This module intentionally contains no async runtime, no producer contract,
//! and no output sink details. It is the narrow waist every collector and
//! every consumer depends on.
//!
//! # Example
//!
//! ```rust
//! use sigmacatch_core::exchange::{Event, Alert, Product};
//! use serde_json::json;
//! use uuid::Uuid;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let event = Event::new(json!({"event_id": 4624}), json!({"event_id": 4624}), b"raw".to_vec());
//! let alert = Alert {
//!     rule_id: Uuid::new_v4(),
//!     rule_title: "Test Rule".into(),
//!     description: None,
//!     rule_path: None,
//!     severity: "medium".into(),
//!     event_json_raw: std::sync::Arc::new(json!({"event_id": 4624})),
//!     event_json: std::sync::Arc::new(json!({"event_id": 4624})),
//!     event_raw: std::sync::Arc::new(b"raw".to_vec()),
//!     event_json_raw_all: None,
//!     contributing: None,
//! };
//! assert_eq!(Product::Windows.as_str(), "windows");
//! # Ok(())
//! # }
//! ```

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

mod logsource_tables;
pub use logsource_tables::{
    CATEGORY_CHANNELS, CHANNEL_TO_SERVICE, PROVIDER_TO_CHANNEL, SERVICE_CHANNELS,
};
use logsource_tables::{category_exclusive_sentinel, get_category};

mod winevt_xml;
pub use winevt_xml::{ParseError, parse_winevt_xml, parse_winevt_xml_both, parse_winevt_xml_raw};

/// Product identifier for rule filtering.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Product {
    /// Microsoft Windows event pipelines.
    #[default]
    Windows,
    /// Linux event pipelines (auditd/syslog/eBPF).
    Linux,
    /// macOS event pipelines (Endpoint Security).
    Macos,
}

impl Product {
    /// Lowercase SigmaHQ `product` value for this platform.
    pub fn as_str(&self) -> &'static str {
        match self {
            Product::Windows => "windows",
            Product::Linux => "linux",
            Product::Macos => "macos",
        }
    }
}

impl std::str::FromStr for Product {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "windows" => Ok(Product::Windows),
            "linux" => Ok(Product::Linux),
            "macos" => Ok(Product::Macos),
            _ => Err(format!("unknown product: {s}")),
        }
    }
}

impl std::fmt::Display for Product {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// A generic event for the detection engine: parsed JSON + raw source bytes.
///
/// The payload fields are `Arc`-shared: cloning an event (per rule match in
/// the detection engine, per channel hand-off) is a reference-count bump,
/// not a deep copy of the JSON tree.
#[derive(Debug, Clone)]
pub struct Event {
    /// Raw JSON as collected from Winevt (preserves original EventData key names).
    /// Used for regression data generation — must match the EVTX content exactly.
    pub event_json_raw: Arc<Value>,
    /// Transformed JSON for Sigma detection (EventData keys have spaces stripped).
    /// Used by the detection engine — makes field paths easier in Sigma rules.
    pub event_json: Arc<Value>,
    /// Raw wire bytes as collected (XML for Winevt/sysmon paths, RFC3164 line
    /// for Linux collectors) — written verbatim to regression `.log` data.
    pub event_raw: Arc<Vec<u8>>,
    /// All grouped records as individual JSON objects for ndjson regression
    /// output: `Some` with one entry per record for collectors that group
    /// records (auditd: SYSCALL, EXECVE, PATH, …), `None` for single-record
    /// sources (Winevt, EVTX), where the one record is `event_json_raw`.
    pub event_json_raw_all: Option<Arc<Vec<Value>>>,
}

impl Event {
    /// Build an event from its JSON views and raw bytes.
    pub fn new(event_json_raw: Value, event_json: Value, event_raw: Vec<u8>) -> Self {
        Self {
            event_json_raw: Arc::new(event_json_raw),
            event_json: Arc::new(event_json),
            event_raw: Arc::new(event_raw),
            event_json_raw_all: None,
        }
    }

    /// Parse a Winevt XML string into an Event.
    /// Stores both raw JSON (for regression) and transformed JSON (for detection).
    pub fn from_xml(xml: &str) -> Result<Self, ParseError> {
        let (json_raw, json) = parse_winevt_xml_both(xml)?;
        let raw = xml.as_bytes().to_vec();
        Ok(Self {
            event_json_raw: Arc::new(json_raw),
            event_json: Arc::new(json),
            event_raw: Arc::new(raw),
            event_json_raw_all: None,
        })
    }

    /// Parse a Winevt XML string into an Event with the logsource fields
    /// (`product`, `service`, `category`) already injected into the detection
    /// view.
    ///
    /// Both JSON views come from a single XML parse, and the injection happens
    /// before the payload is `Arc`-shared — the per-event path therefore pays
    /// for one parse and no deep clone of the transformed tree.
    pub fn from_xml_injected(
        xml: &str,
        product: &str,
        service: Option<&str>,
    ) -> Result<Self, ParseError> {
        let (json_raw, json) = parse_winevt_xml_both(xml)?;
        let json = with_injected_logsource(json, product, service);
        let raw = xml.as_bytes().to_vec();
        Ok(Self {
            event_json_raw: Arc::new(json_raw),
            event_json: Arc::new(json),
            event_raw: Arc::new(raw),
            event_json_raw_all: None,
        })
    }

    /// Parse a Winevt XML string into a replay-only event: the detection view
    /// with the logsource fields injected, nothing else.
    ///
    /// The raw XML and raw JSON views only the regression writer needs are
    /// dropped (`event_json_raw` is JSON null, `event_raw` empty), so a replay
    /// tool neither retains nor clones them. The event time is read from the
    /// detection view, which carries `Event.System.TimeCreated`.
    pub fn from_xml_replay(
        xml: &str,
        product: &str,
        service: Option<&str>,
    ) -> Result<Self, ParseError> {
        let json = parse_winevt_xml(xml)?;
        Ok(Self {
            event_json_raw: Arc::new(Value::Null),
            event_json: Arc::new(with_injected_logsource(json, product, service)),
            event_raw: Arc::new(Vec::new()),
            event_json_raw_all: None,
        })
    }

    /// Build an event from its JSON views and raw bytes, with the logsource
    /// fields already injected into the detection view (no post-Arc clone).
    pub fn new_injected(
        event_json_raw: Value,
        event_json: Value,
        event_raw: Vec<u8>,
        product: &str,
        service: Option<&str>,
    ) -> Self {
        let event_json = with_injected_logsource(event_json, product, service);
        Self {
            event_json_raw: Arc::new(event_json_raw),
            event_json: Arc::new(event_json),
            event_raw: Arc::new(event_raw),
            event_json_raw_all: None,
        }
    }

    /// EventRecordID extracted from the parsed JSON (`Event.System.EventRecordID`).
    /// Record id from the event System section, when present.
    pub fn record_id(&self) -> Option<u64> {
        self.event_json
            .get("Event")?
            .get("System")?
            .get("EventRecordID")
            .and_then(|v| v.as_u64())
    }

    /// Inject `product`, `service`, `category` fields into `event_json`.
    ///
    /// The detection engine's `LogSourceExtractor` reads these fields to prune
    /// incompatible rules at evaluation time. Call this before sending the event
    /// to the detection engine.
    pub fn inject_logsource_fields(&mut self) {
        self.inject_logsource_fields_for("windows", None);
    }

    /// Inject `product` (mandatory) and optional `service` into `event_json`,
    /// resolving `category` from the event's channel like
    /// [`inject_logsource_fields`](Self::inject_logsource_fields).
    ///
    /// Used by non-Windows collectors (auditd) that know their logsource
    /// statically: `service` is passed explicitly and the channel/provider
    /// tables are only consulted when no service is given.
    pub fn inject_logsource_fields_for(&mut self, product: &str, service: Option<&str>) {
        // The JSON is Arc-shared with every clone of this event, so the
        // injected fields are merged into a fresh copy that replaces the
        // shared one (the collector is the sole mutator, pre-channel-send).
        if (*self.event_json).is_object() {
            let json = with_injected_logsource((*self.event_json).clone(), product, service);
            self.event_json = Arc::new(json);
        }
    }
}

/// Logsource fields resolved for an event's detection view.
struct LogsourceFields {
    /// Resolved Sigma service (e.g. `sysmon`, `security`).
    service: Option<String>,
    /// Resolved Sigma category — `None` when the channel/event pair is
    /// unmapped (fail-open) or a Sysmon registry subcategory (fail-open).
    category: Option<String>,
    /// Flattened `EventData` string for classic PowerShell categories.
    ps_data: Option<String>,
}

/// Resolve the logsource fields to inject into the detection view of `json`
/// (the shared core of [`Event::inject_logsource_fields_for`] and the
/// `*_injected` constructors).
fn resolve_logsource_fields(json: &Value, service: Option<&str>) -> LogsourceFields {
    let channel = json_channel(json);
    let provider = json_provider(json);
    let event_id = json_event_id(json);

    let service = service.map(str::to_string).or_else(|| {
        CHANNEL_TO_SERVICE
            .get(channel)
            .map(|s| s.to_string())
            .or_else(|| {
                // Provider → channel → service (two-step resolution).
                PROVIDER_TO_CHANNEL
                    .get(provider)
                    .and_then(|ch| CHANNEL_TO_SERVICE.get(ch))
                    .map(|s| s.to_string())
            })
    });

    let category = get_category(channel, event_id)
        .map(|c| {
            // Sysmon EventID 12 is both registry add (CreateKey) and
            // delete (DeleteKey/DeleteValue); the subcategory table holds
            // one value per channel:event_id, so refine by EventType here.
            // Registry subcategories are filtered out just below, so the
            // refinement has no effect on the injected category today.
            if c == "registry_add" && is_registry_delete_event_type(json) {
                "registry_delete"
            } else {
                c
            }
        })
        .or_else(|| category_exclusive_sentinel(channel))
        .map(str::to_string)
        // The Sysmon registry subcategories (registry_add / registry_set /
        // registry_rename / registry_delete) are children of the Sigma
        // `registry_event` category. rsigma-eval prunes rules by exact
        // category match, so injecting a subcategory would drop the parent
        // `registry_event` rules (the majority of SigmaHQ) while injecting
        // the parent would drop the subcategory rules. Sysmon EID 12/13/14
        // are exclusively registry, so leaving `category` unset (fail-open)
        // keeps both parent- and subcategory-typed rules reachable; the
        // `service: sysmon` + `product: windows` pruning still applies.
        .filter(|c| !is_registry_subcategory(c));

    // Classic PowerShell rules match the generic `Data` field, which the
    // Windows field pipeline maps to `Event.EventData.Data`. The classic
    // events carry unnamed <Data> elements (`Data0`, `Data1`, …) instead, so
    // their joined text is surfaced under that path for `Data|contains`.
    let ps_data = match &category {
        Some(c)
            if c == "ps_classic_start"
                || c == "ps_classic_provider_start"
                || c == "ps_classic_script" =>
        {
            eventdata_to_string(json)
        }
        _ => None,
    };

    LogsourceFields {
        service,
        category,
        ps_data,
    }
}

/// Sigma `category` for a macOS Endpoint Security `EventType`, when the
/// taxonomy has one.
///
/// The macOS collector injects it into the detection view from its own
/// `EventType`; the replay tools rebuild the same view from a stored sample,
/// so the mapping lives here once.
pub fn macos_category(event_type: &str) -> Option<&'static str> {
    match event_type {
        "exec" => Some("process_creation"),
        "create" | "open" | "write" | "unlink" => Some("file_event"),
        "rename" => Some("file_rename"),
        "kextload" => Some("driver_load"),
        _ => None,
    }
}

/// Return `json` with the resolved logsource fields inserted into its root
/// object (no-op when the root is not an object).
fn with_injected_logsource(mut json: Value, product: &str, service: Option<&str>) -> Value {
    let fields = resolve_logsource_fields(&json, service);
    if let Some(map) = json.as_object_mut() {
        map.insert("product".into(), Value::String(product.to_string()));
        if let Some(s) = fields.service {
            map.insert("service".into(), Value::String(s));
        }
        if let Some(c) = fields.category {
            map.insert("category".into(), Value::String(c));
        }
        if let Some(d) = fields.ps_data
            && let Some(Value::Object(event)) = map.get_mut("Event")
        {
            let eventdata = event
                .entry("EventData")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(eventdata) = eventdata
                && !eventdata.contains_key("Data")
            {
                eventdata.insert("Data".into(), Value::String(d));
            }
        }
    }
    json
}

/// EventID extracted from an event's detection JSON.
fn json_event_id(json: &Value) -> u32 {
    let raw = json
        .get("Event")
        .and_then(|v| v.get("System"))
        .and_then(|v| v.get("EventID"));
    match raw {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u32,
        Some(Value::String(s)) => s.parse::<u64>().ok().unwrap_or(0) as u32,
        // Winevt XML encodes `<EventID Qualifiers="..">400</EventID>` as an
        // object with a `#text` member, e.g. `{"#attributes": {...}, "#text": "400"}`.
        // Also handles `{"EventID": {"#text": "400"}}` and `{"EventID": 400}`.
        Some(Value::Object(o)) => {
            if let Some(text) = o.get("#text") {
                match text {
                    Value::Number(n) => n.as_u64().unwrap_or(0) as u32,
                    Value::String(s) => s.parse::<u64>().ok().unwrap_or(0) as u32,
                    _ => 0,
                }
            } else if let Some(event_id) = o.get("EventID") {
                match event_id {
                    Value::Number(n) => n.as_u64().unwrap_or(0) as u32,
                    Value::String(s) => s.parse::<u64>().ok().unwrap_or(0) as u32,
                    Value::Object(o) => o.get("#text").and_then(|t| t.as_u64()).unwrap_or(0) as u32,
                    _ => 0,
                }
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Provider extracted from an event's detection JSON (System.Provider.Name).
fn json_provider(json: &Value) -> &str {
    json.get("Event")
        .and_then(|v| v.get("System"))
        .and_then(|v| v.get("Provider"))
        .and_then(|v| v.get("#attributes"))
        .and_then(|v| v.get("Name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

/// Channel extracted from an event's detection JSON.
///
/// Checks `Event.System.Channel` first (Winevt XML), then `Channel` at the
/// top level (evtx crate output).
fn json_channel(json: &Value) -> &str {
    json.get("Event")
        .and_then(|v| v.get("System"))
        .and_then(|v| v.get("Channel"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("Channel").and_then(|v| v.as_str()))
        .unwrap_or("")
}

/// Flatten the `Event.EventData` values into a single string so the generic
/// Sigma `Data` field can be matched against classic PowerShell event content
/// (e.g. the `HostApplication` command line for `ps_classic_start`).
fn eventdata_to_string(event_json: &Value) -> Option<String> {
    let event = event_json.get("Event")?;
    let eventdata = event.get("EventData")?;
    let map = eventdata.as_object()?;
    let mut parts: Vec<String> = Vec::new();
    for v in map.values() {
        let s = match v {
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::String(s) => s.as_str().to_string(),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|val| match val {
                    Value::String(s) => Some(s.as_str().to_string()),
                    _ => None,
                })
                .collect::<Vec<String>>()
                .join(","),
            Value::Object(_) => "object".to_string(),
            Value::Null => "null".to_string(),
        };
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Whether the event's `EventData.EventType` marks a Sysmon registry deletion
/// (DeleteKey or DeleteValue), refining EventID 12 to the `registry_delete`
/// Sigma category instead of `registry_add`.
fn is_registry_delete_event_type(event_json: &Value) -> bool {
    matches!(
        event_json
            .pointer("/Event/EventData/EventType")
            .and_then(Value::as_str),
        Some("DeleteKey") | Some("DeleteValue")
    )
}

/// True when `c` is a Sysmon registry subcategory that must rely on the
/// fail-open `registry_event` category (rsigma-eval cannot match the parent
/// `registry_event` against a child subcategory value).
fn is_registry_subcategory(c: &str) -> bool {
    matches!(
        c,
        "registry_add" | "registry_set" | "registry_rename" | "registry_delete"
    )
}

// ─── Alert ─────────────────────────────────────────────────────────────────

/// An alert produced when an event matches a Sigma rule.
///
/// The event payload is `Arc`-shared with the originating [`Event`], so
/// building one alert per matched rule never deep-copies the JSON tree.
#[derive(Debug, Clone)]
pub struct Alert {
    /// Matched rule UUID (Sigma `id`).
    pub rule_id: Uuid,
    /// Matched rule title.
    pub rule_title: String,
    /// Matched rule description, when present.
    pub description: Option<String>,
    /// Path of the matched rule file, when known.
    pub rule_path: Option<PathBuf>,
    /// Matched rule severity (`low`/`medium`/`high`/`critical`).
    pub severity: String,
    /// Raw JSON as collected from Winevt (preserves original EventData key names).
    /// Used for regression data generation — must match the EVTX content exactly.
    pub event_json_raw: Arc<Value>,
    /// Transformed JSON for Sigma detection (EventData keys have spaces stripped).
    /// Used by the detection engine.
    pub event_json: Arc<Value>,
    /// Raw wire bytes as collected (see [`Event::event_raw`]).
    pub event_raw: Arc<Vec<u8>>,
    /// All grouped records as individual JSON objects for ndjson regression
    /// output: `Some` with one entry per record for collectors that group
    /// records (auditd: SYSCALL, EXECVE, PATH, …), `None` for single-record
    /// sources (Winevt, EVTX), where the one record is `event_json_raw`.
    pub event_json_raw_all: Option<Arc<Vec<Value>>>,
    /// Base-rule alerts whose events triggered this correlation firing, when
    /// this alert is a correlation result; `None` for a plain detection alert.
    pub contributing: Option<Vec<Alert>>,
}

impl Alert {
    /// True when this alert was produced by a correlation rule rather than a
    /// detection rule.
    pub fn is_correlation(&self) -> bool {
        self.contributing.is_some()
    }

    /// Channel extracted from the event System section (empty when absent).
    pub fn channel(&self) -> &str {
        self.event_json
            .get("Event")
            .and_then(|v| v.get("System"))
            .and_then(|v| v.get("Channel"))
            .and_then(|v| v.as_str())
            .or_else(|| self.event_json.get("Channel").and_then(|v| v.as_str()))
            .unwrap_or("")
    }

    /// Record id from the event System section, when present.
    pub fn record_id(&self) -> Option<u64> {
        self.event_json
            .get("Event")?
            .get("System")?
            .get("EventRecordID")
            .and_then(|v| v.as_u64())
    }

    /// Provider name from the event System section (empty when absent).
    pub fn provider(&self) -> &str {
        if let Some(provider) = self
            .event_json
            .get("Event")
            .and_then(|v| v.get("System"))
            .and_then(|v| v.get("Provider"))
            .and_then(|v| v.get("#attributes"))
            .and_then(|v| v.get("Name"))
            .and_then(|v| v.as_str())
        {
            return provider;
        }
        // Non-Windows collectors carry the provider as a flat field (macOS
        // Endpoint Security uses `Provider`, auditd uses `provider`).
        self.event_json
            .get("Provider")
            .and_then(|v| v.as_str())
            .or_else(|| self.event_json.get("provider").and_then(|v| v.as_str()))
            .unwrap_or("")
    }

    /// Raw wire bytes interpreted as UTF-8; empty string when not valid UTF-8.
    pub fn raw_xml(&self) -> &str {
        std::str::from_utf8(&self.event_raw).unwrap_or("")
    }
}

// ─── RegressionHeader ──────────────────────────────────────────────────────

/// Minimal rule metadata required for regression data generation.
///
/// Decouples the regression data format from `rsigma_eval::result::RuleHeader`.
/// Evolutive — add fields here without touching rsigma internals.
#[derive(Debug, Clone)]
pub struct RegressionHeader {
    /// Rule UUID (Sigma `id`) used as the regression directory/file key.
    pub rule_id: Uuid,
    /// Human-readable rule title stored in `info.yml`.
    pub rule_title: String,
}

impl RegressionHeader {
    /// Convenience constructor.
    pub fn new(rule_id: Uuid, rule_title: String) -> Self {
        Self {
            rule_id,
            rule_title,
        }
    }
}

impl From<Alert> for RegressionHeader {
    fn from(a: Alert) -> Self {
        Self {
            rule_id: a.rule_id,
            rule_title: a.rule_title,
        }
    }
}

/// Resolve the Windows event channels a collector should subscribe to.
///
/// This trait lives in the exchange layer so that the runner/input contract
/// depends on a stable interface rather than on the concrete detection engine.
/// Implementors inspect the loaded rule logsources and an optional custom
/// channel→service mapping.
pub trait ChannelResolver {
    /// Resolve channels from the loaded rules and a custom channel→service map.
    fn resolve_channels(&self, custom_map: &HashMap<String, String>) -> Vec<String>;
}

#[cfg(test)]
mod tests;
